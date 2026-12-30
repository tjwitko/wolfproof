# Upgrading

The four controls come **with** the gate — `wolfproof` pins them — so upgrading the gate upgrades
them. You only upgrade a control separately if you wired it into an editor on its own.

## 1. See what you are on

```text
$ ./node_modules/.bin/wolfproof --version
wolfproof 1.26.1
  terraform-guard  v1.4.0  node_modules @tjwitko/terraform-guard-mcp
  dep-audit        v1.2.0  node_modules @tjwitko/dep-audit-mcp
  secret-guard     v1.1.0  node_modules @tjwitko/secret-guard-mcp
  identity-guard   v1.0.5  node_modules @tjwitko/identity-guard-mcp
tools on PATH
  node             26.5.1
  go               1.27.1
  terraform        1.15.8
  gitleaks         8.30.1
  osv-scanner      2.4.0
  checkov          3.3.10
  python3          3.14.8
  ruff             0.16.2
  semgrep          1.180.0
  pytest           9.1.1
  docker           29.6.2
```

Run it again afterwards. **"The package moved" and "the controls that will run moved" are different
answers**, and only the second one protects anything. Every gate run prints the version of each
control beside where it was found, in the CLI and in the Action's log alike.

The controls are not all that decides a verdict. The scanners they shell out to are the rest: a
semgrep upgrade moves `sast` findings with no wolfproof change, and osv-scanner answers from a live
database, so the same tree and pins can give different dependency findings on different days.
`--version` lists each one on `PATH`, and `not found` for one that is not — a missing scanner
switches its checks off.

## 2. Move the pin

**GitHub Action** — bump **both** references, which name one repository at one version:

```yaml
- uses: tjwitko/wolfproof/.github/actions/control-tooling@v1.26.1
- uses: tjwitko/wolfproof@v1.26.1
```

A workflow left at two versions runs one release's gate on another's toolchain. It is an easy one to
miss: a search for `wolfproof@` does not match the first line.

**npm:**

```bash
npm install --save-dev github:tjwitko/wolfproof#v1.26.1
```

## 3. Refresh what setup wrote

```bash
./node_modules/.bin/wolfproof init --upgrade
```

Upgrading the package does not touch what `wolfproof init` wrote into your project, so without this
a project keeps an older release's stanza and hook indefinitely. `--upgrade` refreshes exactly
those, and nothing it did not write:

| | refreshed when | left alone when |
| --- | --- | --- |
| `AGENTS.md` stanza | it sits between wolfproof's markers, or agent-gate's from an earlier version | there are no markers, or the end marker is missing |
| pre-commit hook | it carries the `Installed by wolfproof init` header, or `Installed by agent-gate-init` | anyone else wrote it |
| `.mcp.json` controls | the entry is one setup wrote, or the control is missing | you defined the control yourself |

The task file is read back from what setup wrote, so you do not have to repeat it — and it is not
quietly dropped, which would switch six checks off. Running it twice changes nothing the second
time. It exits **1** if something of its own could not be refreshed, and says what.

`--force` would also refresh these, and would also overwrite a hook you wrote. Use `--upgrade`.

## 4. Run the new version before you gate on it

**An upgrade can turn a passing project red, deliberately.** When a release fixes a check that was
passing something it should not have, projects relying on that gap start failing. Release notes
call these out under *expect this to fail*.

So run the new version locally first, read what it finds, and move the CI pin once you have — not
the other way round, where the first you hear of it is a red build on someone else's pull request.

**In v1.7.0: a test suite the gate cannot run is exit 3.** In a Java, Kotlin, C#, Rust, PHP or
Ruby project whose task or baseline asks for tests, the gate now finds the test files, has no
runner for them, and exits 3 — in the default mode, where it used to exit 0 with the suite unrun,
and in factory mode, where it used to exit 1. A Java project used to be blocked for having no tests
at all, because Maven's `src/test/java` was not recognised; it now gets the same exit 3. Projects
with a `package.json`, Python test files or a `go.mod` are not affected: the check picks those
runners first. See [Troubleshooting](troubleshooting.md) for what you can do about it, and what
each option costs.

**In v1.8.0: every test suite is run or reported.** The `tests` check used to pick one runner per
project, and a `package.json` meant JavaScript and nothing else, so a suite in another language
beside it — PHP or Ruby in a Laravel or Rails app with front-end tooling, Python in a service with a
`package.json` for its tooling — was neither run nor flagged. Now each suite is handled: JavaScript,
Python and Go suites run, and a Java, Kotlin, C#, Rust, PHP or Ruby suite is exit 3 as above. A
Laravel or Rails project whose task asks for tests can therefore go from exit 0 to exit 3, and a
project with JavaScript and Python tests now runs both.

**In v1.9.0: tests in Java, Kotlin, C#, Rust, PHP and Ruby run.** These suites were found and
exit 3. Now they run, under Maven or Gradle, `dotnet test`, `cargo test`, PHPUnit or Pest, and RSpec or
Minitest — offline, against dependencies the job installed. A passing suite passes, a failing one
blocks (exit 1), and a project whose dependencies or toolchain are not installed in the job is still
exit 3, now naming the step to add. A PHP project that declares PHPUnit or Pest in `composer.json`
and has no `vendor/` blocks, as a JavaScript project does without `node_modules`. And tests with
nothing that says how to run them — no `pom.xml` or `build.gradle`, a `composer.json` or `package.json`
that declares no runner — are exit 3 in every language; a JavaScript project like that used to pass
on an advisory.

**In v1.10.0: a test run that names no test is exit 3, under every runner.** A run that exited 0
with no summary the gate could read used to pass, with an advisory saying so. That was most often
`go test`, which without `-v` prints no count at all, and the declared runners mocha, ava and tap,
whose summaries no pattern read. `go test` now runs with `-v`, and mocha, ava and tap are read in their
own formats, so their suites are counted; a run that still names no test could not run. tap exits 1
when it generates no coverage report, so a passing tap suite used to block; it now passes.

**In v1.10.0: C#, PHP and Kotlin routes are checked for authentication.** A project whose only
routes are ASP.NET Core, Laravel, Symfony, Spring (Kotlin) or Ktor used to get "not checked" from the
authentication check; its unauthenticated routes now block. The credential-comparison finding reads
these languages as well, and is narrower in every language: a name about a credential rather than the credential (`secretId`,
`tokenType`, `passwordResult`, `useResetPassword`, `IS_TOKEN`, an OIDC `idTokenSub`), a property of
an object named for one (`request.email` on a `passwordResetRequest`), a class constant
(`Password::PASSWORD_RESET`), and a password compared with its confirmation are no longer reported.

**In v1.11.0: identity-guard v1.0.3.** Its HTTP Basic rule no longer blocks a JavaScript,
TypeScript or Kotlin variable named `auth` assigned a parenthesised expression; it needs a credential
tuple, `auth=(user, password)`, in a keyword-argument or statement position.

**In v1.11.0: injection through a project helper blocks.** Request data passed to a function of
the project's that builds it into SQL, a shell command, an evaluator or a file path used to be an
advisory at best, because Semgrep's open-source analysis stays inside one function. When the call can
only reach that function, it now blocks, naming the helper (`via injectableQuery() at ...`). Calls
through an object of unknown type, names defined more than once, and SSRF through any helper are
advisories. The injection check takes longer: 10 to 55 per cent on the calibration applications.

**In v1.12.0: a finding can be marked reviewed.** `wolfproof review .` lists injection and
authentication findings by ID (a blocked report's new `reviewable` line, and `reviewable` in
`--json`, point at it), and `.wolfproof-reviewed.json` (or `--reviewed=<file>`) takes one
finding out of the verdict with a reason, until its line changes. Nothing changes for a project
without one. In factory mode, an entry the change adds blocks unless the allowlist approves it.

**In v1.13.0: authentication checked inside the handler counts.** A route whose own handler
checks its caller — a secret compared in constant time, a credential against configuration, a
session or role — and refuses at the top, is no longer reported as open; each one is listed in an
advisory instead, and a route open before can now pass. A review of one of these routes
(`authentication:METHOD /path:file`) now matches no finding and is reported as doing nothing: delete
it.

It can also go the other way. The Go and JavaScript readers took a route's handlers from the text up
to the first `);`, which Go and semicolon-free JavaScript do not write, so a route could be credited
with the check in the handler of a route declared below it. In an Express app without semicolons,
`app.post('/purge', purge)` followed by `app.post('/webhook', webhook)` passed `/purge` because
`webhook` verifies a signature. Each route is now judged by its own handlers, so a route like
`/purge` is reported open. None of the 29 calibration applications had one.

### In v1.14.0

**v1.14.0 changes how the authentication check reads routes, and verdicts move both ways.** A route
reported open can pass, and a route that passed can block. On the 48 projects pinned in
[`calibration/routes.json`](../calibration/routes.json), v1.14.0 reads 3,748 routes where v1.13.0
read 3,880, reports 1,745 of them open where v1.13.0 reported 1,819, and blocks 29 projects where
v1.13.0 blocked 28. A review of a route that now passes matches no
finding and is reported as doing nothing: delete it.

**Flask's decorators and `before_request` hooks count.** `@login_required` from Flask-Login,
Flask-Security's and Flask-JWT-Extended's decorators, Flask-HTTPAuth's `@auth.login_required`, a
project's own decorator that refuses the caller, and a `before_request` hook that refuses now protect
the routes they run for: 19 of microblog's routes and 3 of Flask's tutorial's now pass. A hook that
lets some paths through (`request.path.startswith("/public")`) leaves open the routes whose full path
it matches, and every route whose full path cannot be read. A full path is read from the blueprint's
`url_prefix`, and for flask-restx from the `Api`'s prefix and the namespace's path. It is also read
for a blueprint registered by a helper, in a loop over a list, or made by a factory (`admin =
make_admin()`, or a factory returning `Blueprint(...)`), and for a rule built from the module's names
(`BASE + "/one"` with `BASE = "/api"`). A conditional rule is either path, where v1.13.0 read
`"/a" if ON else "/b"` as "/a". A rule with a part that is not written out has no known path, where
v1.13.0 read `"/x" + SUFFIX` as "/x"; so has one built from a name written by `+=`, from another
module or from the environment. A hook's path rule is taken to reach such a route, which can be
reported open.

**A Flask hook counts on the app it is installed on, and only where that code runs.** A hook
installed by a function (`def init_app(app)`, `target.before_request(check)`) protects the routes of
whatever each call passes it. A hook on an app imported from another module, or made by a factory
(`app = create_app()`, or one returning `Flask(...)` directly), protects that app's routes, and
those under the directory the app is made in. A hook in an app factory counts though the project
never calls the factory, since Flask's CLI and servers do. A hook in a function nothing calls, or
calls only from such a function, or only stores, no longer counts. Names are read as Python reads
them: a helper's local `app`, or a parameter named like the module's app, no longer stands for the
module's app. A flask-restx `Api` is read where it is mounted, on a parameter or by `init_app` in
another file; one mounted on several blueprints is protected only where each is. Each call of a
factory makes its own blueprint, so a hook on `b1 = make_b()` protects the routes declared on `b1`,
not those of `b2 = make_b()`, and those declared inside the factory only when it runs once. A route
that passed on a hook it is not under can now block.

**A Flask route on a class is judged by a hook, not by its first method.** A flask-restx route,
`@ns.route(...)` on a `Resource` class, was judged by the body of the class's first method, so a
sign-in check in its `get` credited an open `post`. No method counts now: not its body, not
`@login_required` on it, and not `method_decorators`. The route is reported open unless a
`before_request` hook protects it: the app's, or that of the blueprint its `Api` is mounted on
(`Api(bp)`, `api.init_app(bp)`). A hook that lets requests through by endpoint leaves it open, since
its endpoint is not read. A class route that passed can now block: move the check into such a hook,
or mark the finding reviewed once a person has read each method. A `MethodView` registered with
`add_url_rule` is not read as a route by either version.

**A Flask route whose rule is a call is checked.** `@routes.route(org_scoped_rule("/login"))` was
not found, so nothing checked it: 19 of redash's routes. They are now found, shown by the path written
in them, and judged like any other route. A hook's path rule is matched against every path the call
can return, and reaches the route when the call cannot be read. redash has 9 with nothing protecting
them: its LDAP, SAML and remote-user sign-in pages, its invitation, password-reset and verification
pages, and `POST /verification_email/`. A raw-string rule (`r"/x"`) is found as well.

**A check inside a handler counts only before any work, and only against the caller who fails it.**
v1.13.0 credited a check that came after a branch doing work for anyone (CTFd's email confirmation
marks the account verified before its sign-in check), and a check pointing the wrong way (`if
current_user.is_authenticated: return redirect(...)`, which turns away signed-in users). A session
value counts as the caller only when its key names the caller: `session.get("user_id")`,
`session[:user_id]`, `"uid" in session`, `req.session.userId` and `req.session?.user` count, and
Ktor's `call.sessions.get<T>()` is unchanged. Sign-in flow state no longer counts (CTFd's OAuth
callback compares `session["nonce"]` with the `state` parameter), nor does a key that is not a
literal (`session[KEY]`). Four of CTFd's routes and microblog's password-reset request page are now
open for these reasons. A route that passed on such a check can now block: move the check to the top
of the handler or onto the route, or mark the finding reviewed if the route is meant to be public.

In JavaScript, a destructuring is reading, not work: `const { newPassword, currentPassword } =
request.body` ahead of a check no longer makes the check count as after work. A destructured name is
read as the property it takes, and a name in a check is followed through up to four assignments, so
`const { email } = request.session.user`, then `findByEmail(email)`, then `if (!user)` counts as the
caller checked. fastify/demo's `PUT /update-password` stays protected for that reason; v1.13.0
credited it for `newPassword === currentPassword`, which compares two of the caller's inputs, and
v1.14.0 does not.

**A JavaScript or Go handler is the function its route's file names.** A named handler was the first
function of that name anywhere in the project, so a route could be credited with another file's
check; such a route can now block. The name is resolved from the route's file, through its imports or
its package, and a method through the receiver's type. A handler imported from a package, or from a
TypeScript path alias, is not read, so a check inside it is not credited.

**A Fastify `autohooks` file protects the routes it reaches, and only those.** `@fastify/autoload`
applies the hooks in a directory's `autohooks` file to that directory's routes, and to its
subdirectories' with `cascadeHooks`. v1.13.0 read such a hook only by the project-wide rule, which
credited every route in the project when the hook's first 120 characters named authentication, and
none otherwise. fastify/demo protects its 12 API routes from `src/routes/api/autohooks.ts`; 11 of them
were reported open, and all 12 now pass on that hook, while its root page stays open. A hook in an
`autohooks` file no longer credits routes outside its directory, so such a route can now block. Each
rule was checked against Fastify 5.12.7 and @fastify/autoload 6.5.1, on 29 routes in 16 apps: none the
check counts as protected was reached by an anonymous request.

**An HTTP client call is not a route.** In JavaScript and TypeScript, `await api.post("/api/groups",
{...})` was read as an Express route. A call whose value is waited for, or that passes only data after
the path, is no longer a route. That removes 139 calls from the calibration projects, 49 of them
reported open: 37 in redash's Playwright helpers, 6 in the React RealWorld client, 5 in BookStack's
front end, and 1 in Gitea's end-to-end helpers. A project blocked only by such calls can now pass, as
the React RealWorld client does. No route among 611 in Express, Fastify, Hono, juice-shop and the MCP
SDK's examples moved.

**Rails routes are reported as not checked, not as protected.** Lines in `config/routes.rb` were read
as Sinatra routes, and a `before_action :authenticate…` in any controller marked them all protected —
on Mastodon, its public profile page among them. Rails routing is now not read as routes, and an
advisory names the files whose routes were not checked: 9 of Mastodon's routes and 1 of
rubygems.org's. A Rails app that passed on that credit passes in the default mode with the advisory,
and blocks in factory mode, as any not-checked advisory does; a policy can drop `auth-rails-unread`
once a person has judged the routes. A Sinatra `before` filter with a path now protects only the
routes it matches, and a filter counts only on what its own block does.

**A credential compared with `==` blocks when no route is read.** The two comparison findings, a
credential or signature compared with `==` and a credential that is vacuous when its variable is
unset, were dropped from the report of a project with no route read. They are reported again, so a
Rails app with such a comparison blocks: rubygems.org keeps the `path_token ==` finding v1.13.0
blocked on, and dvwa and railsgoat newly block, each on a credential compared with `==`. Comparisons
with an empty string or `None` behind a Python `:`, with a credential's owner, with an action named
after a credential, or with an UPPER_CASE constant the source assigns a string are no longer counted;
these were six of 88 matches, and none was a secret compared.

**The fix for an open route names its framework.** A Flask route was told to add a FastAPI
dependency, and every language's advice named all of that language's frameworks. The advice now names
the fix for the framework each open route is written in, and only forms the check credits. A Flask
route on a class is told about a `before_request` hook, the one form that counts for it. A NestJS
`@UseGuards(...)` written below the route decorator now counts, as one above it did.

### In v1.14.1

**In v1.14.1: a plural, or a setting named after a credential, is not the credential.** v1.14.0
read terraform-guard-mcp's `httpTokens !== "optional"`, which tests the EC2 metadata option
`http_tokens`, as a credential compared with `==`, and blocked on it. A name that ends in a plural
(`tokens`, `secrets`, `keys`, `passwords`) or in `method` or `mode` is no longer counted;
`credentials` still is, being as often one `user:password` string as several. On the 48 projects
pinned in [`calibration/routes.json`](../calibration/routes.json), the four control repositories and
this one, 3 of 100 matches drop, each a setting, and none is added. One verdict moves:
terraform-guard-mcp passes. The MCP SDK still blocks, now on its `client_secret !==` comparison
rather than on `token_endpoint_auth_method === 'none'`.

### In v1.14.2

**In v1.14.2: a credential word inside a longer word is not the credential.** v1.14.1 read
CodeMirror's `c.tokenize != fe`, minified into CTFd's theme bundles, as a token compared with `!=`.
The word now counts only where its part of the name ends: at the end, or before `_`, a digit or a
capital. `tokenValue`, `token_hash`, `TOKEN_VALUE` and `credentials` are read as before; `tokenize`
and `TOKENIZER` are not, and neither is a name run together in lower case, such as `tokenvalue`. On
the same 48 projects, four control repositories and this one, 5 of 97 matches drop, all CTFd's
`tokenize`, and none is added. No verdict moves. CTFd still blocks, and its report now names
`mail_password` instead.

**In v1.14.2: a presence test in minified code is a presence test.** The empty-string test
`mail_password===""&&delete e.mail_password`, minified in CTFd's admin bundle, was read as a
password compared with `===`, because the operand was taken up to the next space and read as
`""&&delete`. The operand now ends at `&&`, `||` or `?` (not `?.`). On the same projects, 1 of 92
matches drops, this one, and none is added. No verdict moves. CTFd still blocks, now naming
`credentials==="include"`.

**In v1.14.2: fetch's credentials mode is not a credential.** `credentials === "include"`,
fetch's option for sending cookies, was read as a credential compared with a hardcoded value. A name
ending in `credentials` compared with one of the three values the Fetch standard allows, `omit`,
`same-origin` or `include`, is no longer counted; compared with anything else, it still is. On the
same projects, 1 of 91 matches drops, this one, and none is added. No verdict moves. CTFd still
blocks, now naming its `password == preset_admin_password` comparison in `CTFd/auth.py`.

**In v1.14.2: a comparison minified behind another is examined.** In code with no spaces, a
credential comparison that followed another in the same run of text was never read:
`credentials==="include"?a:b.password==="hunter"` was one match, about the first comparison, which
is skipped. Each is now examined, so a minified bundle can report one it did not before. On the same
projects, three more comparisons are examined, all in CTFd and none of them a credential, and no
finding or verdict moves.

### In v1.15.0

**In v1.15.0: a credential compared with one character is not counted.** Jellyfin's header
parser reads the `Authorization` header a character at a time into a variable named `token`, and
`token == '"'`, `token == ','` and `token == '='` were each read as a token compared with `==`. A
comparison with one quoted character, or one escape such as `'\''`, is no longer counted: in C#,
Java, C, Go and Rust that is a character, not a credential, and in any language a timing leak of one
character tells an attacker nothing a guess would not. A literal with more after it (`'a' + rest`)
is still read. On the same projects, 5 of 90 matches drop, all Jellyfin's, and none is added. No
finding or verdict moves: Jellyfin's report already named its QuickConnect `secret` comparison.

**In v1.15.0: the built image can be scanned.** Name it — `trivy-image: myapp:ci` in the Action,
`--trivy-image=myapp:ci` on the command line — and Trivy scans its OS and language packages. A
vulnerability at `HIGH` or above with a fixed version blocks (`trivy-severity` moves the line); the
rest are advisories. Nothing changes for a run that names no image. Expect a first run to block:
each of seven images on one machine with packages Trivy could check had at least one, from 2 in
`alpine:latest` to 298 in `node:22`. A scan that cannot run makes the run incomplete (exit 3). The
Action installs Trivy v0.76.0 itself, checked against its SHA-256.

**In v1.15.0: the source can be analysed with CodeQL.** Turn it on — `codeql: true` in the
Action, `--codeql` on the command line — and CodeQL's code-scanning suite runs for each language it
finds; a result at error level blocks, the rest are advisories, and a language it could not analyse
makes the run incomplete. Nothing changes for a run that does not ask for it. Without GitHub
Advanced Security, CodeQL's licence allows this only for open-source code; see
[CodeQL](checks.md#codeql-opt-in). Go, Swift and Kotlin are built first, by CodeQL's autobuild. On
the 13 corpus fixtures it took 10 to 18 seconds each and found one error-level result. The Action
installs the CodeQL bundle 2.27.3 itself, checked against its SHA-256. A CodeQL finding is reviewed
like any other, by ID: `wolfproof review <project> --codeql` lists them.

**In v1.15.0: decorators no longer stall the authentication check.** The pattern for a NestJS
controller-wide guard backtracked exponentially on a guard followed by decorators with spaces after
them and no class: twelve held the gate past 30 seconds, and each one more took eleven times longer.
It now takes linear time and matches the same text. On the same projects no route count, finding or
verdict moves.

### In v1.15.1

**In v1.15.1: a CodeQL build that fails says why.** When CodeQL's autobuild cannot build a
language, the incomplete line now quotes the build's own cause: `xcodebuild` needing Xcode, Gradle
unable to download itself, Maven unable to resolve a dependency. Before, it often quoted a heading
that ended in a colon, or CodeQL's "Spawned process exited abnormally". The verdict is unchanged:
the run is still incomplete (exit 3). Go's extractor can still end on its own summary,
"Extraction failed for all discovered Go projects".

### In v1.16.0

**In v1.16.0: only new findings block, with a snapshot.** `wolfproof known .` writes the blocking
findings a project has now to `.wolfproof-known.json`; committed, those are counted and do not
block, and a finding a later change adds blocks as before. Nothing changes for a project without
one. A hardcoded secret, a manifest no scanner read, the build and the checks gated on the task are
never snapshotted. `--known=<file>` and the Action's `known` input take one from outside the
project; in factory mode, an entry a change adds to the project's file blocks, and the allowlist
(`known-finding`) can approve only the change that writes the first snapshot. See
[Known findings](configuration.md#known-findings).

**In v1.16.0: a `package.json` with no lockfile is scanned anyway.** Its direct dependencies
are checked at the lowest version each range allows, and a high or critical CVE found that way
blocks; the missing lockfile still blocks, as before, because transitive dependencies are not
checked. A project with no lockfile was blocked already, so no verdict moves from clean to blocked,
but the report can list CVEs it did not before. Raising a range's lower bound past the fix clears one.
In the regression corpus, webhook-haiku gains one: uuid 9.0.1 (GHSA-w5hq-g745-h8pq). A snapshot can
hold the missing lockfile; when one is later committed, `wolfproof known` adds its transitive
findings once ([Known findings](configuration.md#known-findings)). Other manifests that need a lockfile
are unchanged.

**In v1.16.0: every credential compared with `==` has an ID.** The authentication check names the
first credential a project compares with an ordinary equality operator, and now gives every one it
finds an ID, as it does an open route. They can be reviewed by ID, so the report's `reviewable`
count includes them and `wolfproof review .` lists them. The finding and the verdict are unchanged:
on the 53 calibration projects, no authentication finding or verdict moved against v1.15.1, and the
rule accepts the same 85 comparisons.

**In v1.16.0: `--json` lists findings one per location.** `records` has one entry per finding
with an ID — `id`, `check`, `file`, `line`, `blocking`, `known`, `reviewed` — and `known` lists the
findings a snapshot set aside. `findings` and `advisories` are unchanged.

**In v1.16.0: the licence is AGPL-3.0-only.** wolfproof is under the GNU Affero General Public
License v3.0 from this release; v1.15.1 and every release before it stay under Apache-2.0. Running
it on your own projects, as a CLI, hook or Action, asks nothing of you. If you ship wolfproof, or run
a modified version as a service for others, the AGPL asks you to publish that source under the AGPL
too.

### In v1.16.1

**In v1.16.1: the dep-audit control is v1.0.3.** Importing dep-audit no longer clears the
importer's environment; up to v1.0.2 it deleted every variable but PATH, HOME and SCAN_ROOT as it
loaded, and now does so only when its server starts. Verdicts do not change: the gate already ran
dep-audit's severity bands in a process of its own, and still does, for a project that hands it an
older dep-audit. Like wolfproof, dep-audit is AGPL-3.0-only from this version.

### In v1.16.2

**In v1.16.2: a range with an `||` alternative that has no lower bound is not checked.** In a
`package.json` with no lockfile, `<2.0.0 || >=3.0.0` was checked at 3.0.0, the lowest bound among
the other alternatives, though it allows every 1.x, and the dependency counted as checked. It is
now listed as not checked, as `<2.0.0` alone already was. The report's wording for these is now
"have no lowest version and were not" (it said "name no version"). A finding that only the higher
version had is no longer reported: raise the range's lower bound, or commit the lockfile, to have
the dependency checked.

**In v1.16.2: `wolfproof known` names its exception when it uses it.** After adding a committed
lockfile's findings, it ended with "New findings are never added to an existing snapshot". That
line now reads "No other new finding is added to an existing snapshot"; a run that adds nothing
still prints the original.

**In v1.16.2: `wolfproof known` keeps a workspace member's entry when the lockfile is committed
at the root.** A `package-lock.json` at the workspace root covers `web/package.json`, so the
member's entry for the missing lockfile matched nothing; the command looked for the lockfile only in
`web/`, found none, and removed the entry with nothing added and nothing said. The root lockfile
holds every member's packages and the root's, and its findings cannot be told apart by member, so
none are added in one member's place: the command now says so and keeps the entry, to delete once
the lockfile's findings are fixed or reviewed. Those findings block, as any new finding does.

**In v1.16.2: prereleases are ordered as semver orders them.** In a `package.json` with no
lockfile, `1.0.0-rc.9 || 1.0.0-rc.10` was checked at rc.10 and `1.0.0-beta.2 || 1.0.0-beta.10` at
beta.10, the alternatives compared as text; both are now checked at the lower one. `>1.2.3-beta`
was checked at 1.2.4, a patch above a version the range allows; it is now checked at 1.2.3. A
finding only the higher version had is no longer reported, and one 1.2.3 has that 1.2.4 does not is
new.

**In v1.16.2: an alias and a direct dependency on the same package are both checked.** In a
`package.json` with no lockfile declaring `"old-lodash": "npm:lodash@^4.17.4"` and
`"lodash": "^4.17.21"`, both were written to the same entry of the scan's lockfile, and only the one
declared last was scanned. Each is now its own entry, as npm writes an alias, so a finding in either
version is reported.

**In v1.16.2: `--json` carries `configError`, and the corpus says why a fixture was INCOMPLETE.**
The JSON document has a `configError` field, the configuration error that made the run incomplete
(`.agent-gate.json` still present, for one) or `null`; it was only in the text report. The corpus
runner prints, under an INCOMPLETE fixture, every control that did not run, every check that could
not, and the configuration error, instead of a line with no reason.

### In v1.16.3

**In v1.16.3: `wolfproof known` counts a workspace's members' direct dependencies as direct when
it adds a root lockfile's findings.** A root `package.json` with `workspaces` and a snapshot entry
for its missing lockfile, once that lockfile was committed, had every finding added that the root
did not declare directly, the members' direct dependencies among them, though those were scanned
without a lockfile exactly as the root's were. Now a finding in any member's direct dependency
blocks, as the root's do, and only packages nothing in the workspace declares directly are added.
The members are read from `workspaces` (an array, or `{ packages: [...] }`) and from
`pnpm-workspace.yaml`; a pattern that is not a path or a `*` glob (`**`, `?`, braces, brackets),
a member that cannot be read, or a `pnpm-workspace.yaml` that does not parse or has no `packages`
list, makes the command add nothing, say so, and keep the entry. A
workspace whose root lockfile was already added by an earlier run is not affected: the command
only adds once.

### In v1.16.4

Fifteen changes. The first seven share one shape: a part of the gate that could not read its input
said "nothing there", which is the answer that passes. Each now says what it did not read, and
nothing is judged over an input that was not read. The rest are about `wolfproof known`, factory
mode, checkov, C# tests, the `tests` line and signature IDs.

These can turn a passing project red. Each note says how, and what to do:

- **Exit 1, in either mode:** an `authentication:signature:<Language>` entry in a snapshot or review
  file, from before each comparison had its own ID; a `package.json` that is not valid JSON;
  dependencies declared indirectly with no lockfile; a lockfile hand-off `wolfproof known` now
  refuses, for a snapshot entry with no list of peers or for a workspace member.
- **Exit 3, in either mode:** a code file the checks did not read; a Dockerfile that cannot be read.
- **Factory mode only:** YAML the manifest checks did not read, Helm templates among it; a large
  YAML, SQL or Terraform file, or a broken symbolic link (`skipped-files`); a name added by hand to
  a snapshot entry's `declared` list; two Terraform roots whose names make a line readable as
  either; a checkov that is installed and cannot start.

**In v1.16.4: a `package.json` that does not parse is unscanned, not "0 checked".** The scan of
a `package.json` with no lockfile reported one that was not JSON as `(0 checked)`, which counted as
read: the dependency family was judged over it, and `wolfproof known` removed the entries its earlier
scan had produced. It is now reported with the other manifests no scanner read, with the reason
(`could not be parsed as JSON`), it blocks like them, and no dependency entry is judged while it
stands. Can turn a passing project red: only one whose `package.json` is not valid JSON.

**In v1.16.4: a Dockerfile that cannot be read is could-not-run.** It was skipped as a file
with no `FROM`: its end-of-life finding left the run with nothing in could-not-run, and its snapshot
entries matched nothing. The run now exits 3 naming the file, and its entries are not judged.

**In v1.16.4: a code file the checks did not read is could-not-run.** Authentication, code
quality, immutability, retention, secret rotation, the manifest contract and the test check stop
reading a source file at 512 KB, and said nothing: a project whose only source file was 600 KB, with
an open `DELETE /admin` route in it, passed, with four checks reporting it had no source files. A
code file over the limit for its language, or one that cannot be opened, now makes the run exit 3,
in the default mode and in factory mode, with a `source_files:` entry naming each file, its size and
the reason. The limit is 512 KB for every language except C and C++, which only injection reads,
up to 1 MB; a file between the two limits is marked as within injection's. A snapshot entry naming
such a file is not judged. Can turn a passing project to exit 3: split the file, or, when it is
generated or vendored, move it under `dist/` or `build/`, or declare its directory a fixture with a
reason. No factory policy drops it; a fixture marker there is a grant the allowlist has to approve.
Of the 34 calibration checkouts, four have such a file and now exit 3: CTFd (six JavaScript
bundles), juice-shop (`three.js`), WebGoat (`ace.js`) and NetBox (a 6 MB table of place codes in a
`.py` file).

**In v1.16.4: a YAML, SQL or Terraform file over 512 KB is named above the verdict.** Immutability,
retention, the Kubernetes manifest check and the IAM and manifest contracts skip one that size, or
one they cannot open, and the "not read" line above the verdict now lists them. The run's exit code
does not change. In factory mode the line is the `skipped-files` advisory, could-not-run by default
like `unread-code`, and a policy can drop it. `--json` lists these and the code files above under
`skippedFiles`, each with `code` true or false. A lockfile the dependency scanner reads
(`pnpm-lock.yaml` is the one with an extension these checks read) is not listed at any size. A
symbolic link to a file that is not there is listed with these files whatever its extension, a link
named `.py` included: it is never the `source_files:` entry a skipped code file gets. So in the
default mode it is a line, and the line does not change the exit code; in factory mode it is
`skipped-files` like the rest, and the run is incomplete, exit 3, until the link is repaired or
removed or the policy drops the advisory. The line is not all a link named `.py` gets: the build
check compiles it by name, cannot open it, and reports a blocking finding in either mode.

**In v1.16.4: dependencies declared indirectly need a lockfile.** A `pyproject.toml` with
`dynamic = ["dependencies"]` (setuptools, reading them from a requirements file), one whose
dependencies are only in `[tool.pdm.dev-dependencies]` or `[tool.uv] dev-dependencies`, and a
`Gemfile` whose only declaration is `gemspec` each read as declaring nothing, so none needed a
lockfile. Each counts as declaring now. Can turn a passing project red: commit the lockfile
(`pip freeze`, `pdm lock`, `uv lock`, `bundle lock`), or hold the finding in a snapshot.

**In v1.16.4: `wolfproof known` counts `peerDependencies` as declared when it adds a lockfile's
findings.** npm 7 and later install peers and write them to the lockfile, so a peer added in the
change that commits the lockfile had its findings added as if they were transitive. The entry
written for a `package.json` with no lockfile now lists its peers, and the relock step compares and
counts them as direct. An entry written by an earlier version for a `package.json` that already had
peers lists none of them, so its relock is refused as "declares packages its entry does not list",
the lockfile's findings block, and the entry is kept: review them, then delete it by hand. The scan
without a lockfile still does not scan peers.

**In v1.16.4: Helm templates and YAML that does not parse are not read as manifests.** The
Kubernetes manifest, manifest-contract and IAM-contract checks read a file that failed to parse as
whatever the parser salvaged, and read `{{ .Values.image }}` as nested mappings rather than as the
unexpanded value it is. Neither is read now, and the checks name the files they did not read. A
file is a template when an unquoted `{{ … }}` stands where YAML expects a key, a value or a list
item, which the parsed document decides: `{{` in a comment, in a quoted or plain string or in a
block of text (a Prometheus rule, an Argo parameter, a container argument, `${{ }}` in a workflow)
is text, and that file is read exactly as before. A variable the code requires is unknown rather
than missing only when a file that was not read could have set it; a file that parsed and holds no
workload changes nothing. A template is checked by rendering it (`helm template`) and running the
gate over the output. A document cut short in a way that still parses is read as it stands; nothing
in its text says it is incomplete.

In factory mode a file that was not read is never information. Each message has its own advisory
id, all of class not-checked, so each blocks until the file is rendered or repaired, or the policy
says otherwise: `k8s-yaml-unread`, `k8s-none-read` (no manifest was read and some YAML was not),
`iam-yaml-unread`, `manifest-contract-unread` and `manifest-contract-no-workload-read`. That
includes a file that is not a manifest and does not parse as YAML, such as a Rails
`config/database.yml` written in ERB: three of the 34 calibration checkouts have a file that does
not parse (juice-shop, Mastodon, RailsGoat), none of them a manifest, and none lost a finding.

**In v1.16.4: in factory mode, a name added to a snapshot entry's `declared` list blocks.** The
entry for a `package.json` with no lockfile lists what it declared when the snapshot was taken, and
`wolfproof known` adds a new lockfile's findings only while the `package.json` declares nothing
else. The command reads the list from the snapshot file as it is, so a change that declared a
dependency, committed the lockfile and wrote the name into the list in `.wolfproof-known.json` was
refused nothing, and factory mode did not see the edit: the entry's grant is its ID, which had not
changed. Each name a change adds to the list of an entry that was at the base is now a grant of its
own, `known-declared`, listed in `--json` under `factory.grants`, and it blocks whatever the
allowlist says; an allowlist entry of that kind is ignored and reported. A name removed, the list
removed, and the list of an entry the change itself adds grant nothing more than before. The
command never adds a name to a list, so only a change that edits one by hand is affected. The
default mode is unchanged: there the project's snapshot is a record the change can edit, this line
of it included, and the edit is in the diff a reviewer reads. A snapshot kept outside the project
(`wolfproof known . --file <path>`, then `--known=<file>`) cannot be edited by the change in either
mode.

**In v1.16.4: `wolfproof known` holds each workspace member to its own entry before it adds a
root lockfile's findings.** The refusal for a dependency declared since the snapshot compared only
the root `package.json` with the root's entry. A member's names counted as direct and were compared
with nothing, so a change that declared express in `packages/web/package.json` and committed the
root lockfile had the finding in qs, which express brings in, added through the root's entry. Now
the root lockfile adds nothing while any member declares a package its own entry does not list, has
an entry with no list, or declares packages and has no entry at all; the command names up to five
such members, with up to ten of each one's packages, counts the rest, and keeps the root's entry. This can refuse a lockfile an earlier version added
findings for, and then those findings block. Two cases to expect. A member's entry deleted by hand
before the root's lockfile was added: restore it from the snapshot's history, or fix or review the
findings. A member the snapshot never held as having no lockfile (it was added since, it had its
own lockfile then, or it is under a skipped directory): the root lockfile is refused while that
member declares anything. The message for a member's kept entry now says not to
delete it before the lockfile's findings have been added for the root. `--json` consumers: a
refused root entry in `relocked` carries `member: true` when a member is among the reasons, and a
member's entry carries `root` naming the root `package.json` whose entry is still held.

**In v1.16.4: in factory mode, a name the project chooses no longer decides what a line under
it means.** Some lines open with a label the gate did not choose: a Terraform root's path in
`checkov (infra): …`, in the plan's line and in the resource census; the kind of template checkov
reported on in `iac templates (CloudFormation): …`; the image in `trivy (app:1): …`. Factory mode
read that label up to the first `)`, and it went wrong in two directions. For a root with `)` in
its name, `net (prod)` for one, every such line was an advisory it could not classify: a scan that
found nothing blocked (exit 1), and so did a checkov that could not run, which is exit 3 for any
other root. And a label written like the end of one message and the start of another chose the
line's class. With a directory called `a): 0 finding(s) in your own configuration (b`, a checkov
that did not run there read as its "found nothing" line, which is information: exit 0 where every
other root gets exit 3. Its findings read the same way, so a policy that blocks checkov's findings
(`"checkov": "block"`) let them through with exit 0. The label is now compared with the names the
gate wrote in this run, the roots it scanned, the kinds checkov reported and the image it was given,
and is never read by its brackets. Verdicts move both ways, in factory mode only. A project blocked
only by a bracket in a name goes to exit 0, or to exit 3 where the tool could not run. A could-not-run
or a finding that a name was hiding is exit 3 again, or blocks under a policy that blocks it. Can
turn a passing project red: only one with two Terraform roots where one's path is the other's
followed by `): ` and more, so that a line could be about either and the two readings differ. That
line blocks as unclassified and names both roots; rename one directory. The printed lines are
unchanged, and so is the default mode.

**In v1.16.4: the gate leaves no Python bytecode in the project.** The build check's
`python3 -m py_compile` wrote `__pycache__/` beside every Python file it compiled, and the test
check's pytest wrote one for each module the suite imported. On a checkout that does not ignore
`__pycache__/`, the next `--factory` run read those as files the change wrote where no source
check looks and blocked: "1 file(s) this change wrote under __pycache__". A machine with
`PYTHONDONTWRITEBYTECODE` set never saw the pytest half, and Apple's `/usr/bin/python3`, which
keeps its bytecode under `~/Library/Caches`, saw neither. Now `py_compile` writes to a temporary
directory that is removed afterwards (`PYTHONPYCACHEPREFIX`, or the one already set in the
environment), and pytest and the `pytest --version` probes run with `PYTHONDONTWRITEBYTECODE=1`,
which the suite's own subprocesses inherit. A `__pycache__/` an earlier run left is still there and
still blocks in factory mode: delete it once. Not covered: Python before 3.8 does not read
`PYTHONPYCACHEPREFIX`, so `py_compile` there writes beside the source as before; and pytest still
writes `.pytest_cache/`, which holds its own `.gitignore` and is not one of the directories factory
mode blocks on.

**In v1.16.4: a checkov that is installed and cannot run is no longer called "not installed".**
The Dockerfile, template and Terraform checks each ran `checkov --version` before the scan and read
any failure of it as absence. They now start the scan and nothing else; checkov is absent when the
scan cannot be started and nothing on `PATH` is named `checkov`. With checkov working, nothing a run
reports has changed. With no checkov, a Dockerfile and a CloudFormation, ARM or Bicep template still
get "checkov is not installed", could-not-run in factory mode.

With no checkov, a Terraform project's run has one new line: "checkov: not installed, so its
rules did not run over the Terraform here (.). checkov is optional for Terraform, and what it finds
there is advisory." It is said once, naming every Terraform root. Until now such a run said nothing
about checkov outside the toolchain report, which is in `--json` and `--version` only. The line is
information, advisory id `checkov-absent`: no verdict moves on it in either mode, and a policy that
blocks checkov's findings does not reach it. A pipeline that requires checkov on Terraform can map
`checkov-absent` to `incomplete` in its policy.

What else changes is the install that is there and fails. One whose Python has lost the module: for
a Dockerfile and a template the advisory now reads "checkov did NOT run to completion (exit 1, no
output)", could-not-run as before, and for Terraform, where that install was read as absent and
nothing was said, the run now reports "checkov (.): produced no output (exit 1)" with what checkov
printed. One the system cannot start at all, which is what a pipx or venv install becomes when its
Python is upgraded or removed (a script whose `#!` line names an interpreter that is gone, or a link
to a file that is gone): all three checks report "checkov did NOT run to completion
(/home/me/.local/bin/checkov is on PATH and could not be started: its #! line names
/home/me/.local/pipx/venvs/checkov/bin/python, which does not exist)". Both are could-not-run, so in
factory mode a Terraform project with such an install is exit 3 where it was judged as if checkov
were absent. Repair or remove the install.

Also: "dockerfile: checkov's output could not be parsed" had no class, so factory
mode blocked on it (exit 1) as an unclassified advisory. It is could-not-run, exit 3, like the same
message for templates and Terraform. A gate run starts checkov one time fewer per check that uses it.

**In v1.16.4: C# tests with no project file say so where the .NET SDK is missing too.** With no
`.sln`, `.slnx` or `.csproj` to build them with, the test check said "there is no .sln, .slnx or
.csproj" on a machine with the SDK and "the .NET SDK is not installed here" on one without, because it
asked for the SDK first. It now settles what to build first, as it does for every other language, so
the message names what the project lacks on both. The verdict is the same either way: could not run,
exit 3. With a project file and no SDK the message is unchanged.

**In v1.16.4: the `tests` line says how long the suite took.** A suite that passes is reported as
`tests: ran under node --test — 19 of 19 passed in 41s (limit 120s).`: the time, and the limit
`WOLFPROOF_TEST_TIMEOUT` or its default gave it. Each suite of a project with several has its own
line and its own time. The verdict is unchanged, and so is the finding for a suite that fails. If you
read the line with a pattern that ends at `passed.`, it no longer matches. The line now differs from
run to run, so two runs' advisories are no longer equal as text.

**In v1.16.4: each signature compared with `==` has its own ID.** The authentication check's
finding for a request signature compared with an ordinary equality operator had one ID per language,
`authentication:signature:Python`, so a snapshot or a review that held one such comparison held every
one a later change added in that language: a second webhook verified the same way passed. Each
comparison now has an ID of its own, `authentication:signature:<file>:<hash of the line>`, like a
credential's, and the finding names where they are, `(hooks.py:12, billing.py:40)`. Whether a project
has the finding is decided as before. Can turn a passing project red: one whose snapshot or review
file holds the old language ID. That entry now matches no finding, and the gate says so, so each
comparison blocks until it is fixed or reviewed by its new ID (`wolfproof review .` lists them).
`wolfproof known` will not add them to an existing snapshot; delete it and run the command again to
take in what is there now, and read the diff. `wolfproof review` also says what voids an entry by what
its ID names: a line for a comparison, the variable for an unset credential, and a route only for an
open route, where it said "the route's method, path or file" for every authentication ID.

### In v1.16.5

Nine changes. Two are the gate's own: a directory it cannot list, and a workspace member it cannot
read or a pattern it cannot resolve, now say so instead of reading as empty. Six come with the four
controls' patch releases, and one with the end-of-life data.

These can turn a passing project red. Each note says how, and what to do:

- **Exit 1, in either mode:** a credential in a project the gate is given through a symbolic link;
  a Python HTTP Basic tuple whose parts are calls; a Dockerfile on Go 1.2 to 1.9, Python 2.1 to 2.5
  or Ruby 1.8; a root lockfile that `wolfproof known` now refuses for a workspace that names members
  with an extglob or has one it cannot read.
- **Exit 3, in either mode:** a directory the gate's user cannot list or enter, unless git ignores it
  and tracks nothing under it.
- **Factory mode only:** a directory like that which git ignores (`unread-ignored-dirs`), until the
  policy accepts it. This changed twice since: see the notes in v1.16.6 and v1.16.7.

One can turn a red project green: JavaScript or TypeScript that the HTTP Basic rule read as a tuple.

**In v1.16.5: `wolfproof known` refuses a root lockfile when a workspace pattern is an extglob or
a member cannot be read.** Before it adds a root lockfile's findings, the command reads which
members the workspace has, so that their direct dependencies count as direct. Two kinds of input
read as "no member here" and not as "not known":

- **An extglob** (`packages/@(web|api)`, `packages/!(legacy)`, `packages/+(web)`) was taken as a
  directory name and matched nothing. A pattern that opens with `!(` was dropped as an exclusion.
- **A directory a pattern walks that could not be listed, and a member that could not be looked
  into,** for instance for lack of permission.

Either way the member's direct dependencies were not counted, and it was not held to its own
entry. A finding one has at its locked version was added through the root's entry. So was one a
package it declared in the same change brought in: with `packages/@(web|api)` and express added to
`packages/web/package.json` beside the root lockfile, qs's finding was added, where `packages/*`
refuses the lockfile. Each now leaves the members unknown: nothing is added, the command names the
pattern or the directory, and the entry is kept, as for `packages/**`.

Can turn a passing project red, only when the command adds a root lockfile's findings, and only for
a workspace that names members with an extglob or has one it cannot read. Those findings then block
until fixed or reviewed. Write the members as paths or `*` globs. A symbolic link that `*` matches
is now followed, so a member reached through one counts. Through the CLI, a member that cannot be
read usually stops a run earlier (the dependency scan, or the build check, cannot read it either),
so the extglob is the case to expect.

**In v1.16.5: a directory the gate cannot list is could-not-run.** Every check walks the
project, and each read a directory it could not list as an empty one. Two shapes, both reproduced on
v1.16.4 with a project whose only Python file, `lib/secret/b.py`, has a syntax error (exit 1 when
readable):

- **A directory that can be listed and not entered** (`chmod 644 lib`): every check skipped
  `lib/secret/` without a word, the dependency search said "no dependency manifest was found", and
  the run **exited 0**, in the default mode and in factory mode.
- **A directory that cannot be listed** (`chmod 311 lib/secret`): the build check's walk threw.
  The gate caught it as "the gate itself failed", exit 3, and lost the whole run. `wolfproof known`
  did not catch it and ended with Node's exit 1, a code it does not have.

Now each such directory is a `source_files:` entry naming it, could-not-run, exit 3 in either
mode. The build check says it did not syntax-check the files there. When no manifest was found
elsewhere, the dependency search says whether one is there is not known, where it said "not
applicable". A snapshot entry naming a file under such a directory is not judged. `--json` lists
the directories under `unreadDirectories`. Directories every check skips (`node_modules/`,
`dist/`, `build/` and the rest) are not named.

One exception: inside a git repository, a directory `git check-ignore` reports as ignored, with no
file under it that git tracks, is a line above the verdict, not could-not-run. The case is a
docker-compose bind mount such as `./data/postgres`, owned by the container's user with mode 700
and ignored: without the exception every run of that project would exit 3, and the only way out was
`sudo chmod` or moving the volume. In factory mode the line is the `unread-ignored-dirs` advisory,
could-not-run unless the policy accepts it (no longer so: see the notes in v1.16.6 and
v1.16.7). `unreadDirectories` marks each such directory
`ignored: true`. A directory git tracks anything under, and any directory outside a git repository,
is could-not-run as above.

`wolfproof known` now exits 3 if anything escapes it, with "the command itself failed" and the
reason, as the gate does.

Can turn a passing project to exit 3: only one with a directory the gate's user cannot list or
enter, other than one git ignores. Make it readable by that user, or remove it. In factory mode an
ignored one is exit 3 too, until the policy accepts `unread-ignored-dirs`. Later versions changed
the factory-mode part: see the notes in v1.16.6 and v1.16.7.

**In v1.16.5: the controls are terraform-guard v1.1.3, dep-audit v1.0.4, secret-guard v1.0.3
and identity-guard v1.0.4.** Each now compares real paths when it checks that a path stays inside
the project. Each compared the text of the path, so a symbolic link inside the project that leads out
of it passed, and a project reached through a link was misjudged. The notes below say what that, and
each control's other change, does to a run. terraform-guard, secret-guard and identity-guard are
AGPL-3.0-only from these versions, as wolfproof and dep-audit already were.

**In v1.16.5: a project named through a symbolic link has its credentials scanned.** gitleaks
scans nothing when the last part of the path it is given is a link to a directory. The gate hands
secret-guard the project path as given, so `wolfproof ./link-to-project` reported no hardcoded
credential whatever the project held. Reproduced on v1.16.4: a project holding a GitHub token
exits 1 when named directly and **0 when named through a link**. secret-guard now scans the real
directory, and both exit 1. A link earlier in the path, such as macOS's `/tmp`, was not affected.

**In v1.16.5: the HTTP Basic rule reads the credential tuple in Python files only.**
`auth=(user, password)` is Python syntax. In JavaScript and TypeScript `(a, b)` is the comma
operator, and v1.16.4 blocked some of it as Basic authentication. A file with
`const a = 1, auth = (b, c);` and `auth = (console.log("x"), process.env.TOKEN);` exits 1 on v1.16.4
with two "workload identity" findings, and 0 now. The `HTTPBasicAuth` and `BasicAuth` classes and an
`Authorization: Basic` header are still read in every language. In Python the tuple's parts may now
hold calls, so `auth=(str(os.getenv("U")), p)` blocks, where v1.16.4 passed it.

**In v1.16.5: dep-audit counts more Python dependencies as direct.** It reads `requirements.txt`
and `pyproject.toml` entries as PEP 508. Before, these were classed as transitive:

- CRLF line endings;
- a marker with no version;
- a version in parentheses;
- a URL reference;
- extras, single quotes and inline arrays in `pyproject.toml`.

Names are compared after PEP 503 normalisation (`python_jose` is `python-jose`). The gate's verdict
does not read this field: the change shows in `check_dependencies`' own result, `direct: true`, as an
editor or the agent loop receives it. Poetry's `[tool.poetry.dependencies]` is still not read.

**In v1.16.5: a scan path or working directory through a symbolic link out of the root is
refused.** secret-guard, dep-audit and identity-guard refuse a path whose real location is outside
`SCAN_ROOT`, and terraform-guard one outside `TF_WORKING_ROOT`. Each now also refuses a path that
does not exist, as outside the root when it lies below a link that leaves it. Before, the text of
the path decided. The gate names `.` and the Terraform directories its own walk finds, and the walk
does not follow a link to a directory. So the gate's verdicts do not move: a project whose `infra`
is a link to Terraform outside it reports "no Terraform configuration was found" before and after.
A caller that names its own path, such as an editor or the agent loop's model, can now be refused.

**In v1.16.5: `terraform_plan` refuses a `var_file` outside the working root.** It joined
`var_file` onto the working directory unchecked. terraform quotes a var file's lines in its parse
errors, and `terraform_plan` returns up to 4,000 characters of the error, so a file outside the root
could be read back through it. `var_file` is now resolved relative to `working_dir` and must stay
inside `TF_WORKING_ROOT`, so a shared `../env/prod.tfvars` inside the root still works. The gate
never passes a `var_file`, so only a direct caller sees this.

Can turn a passing project red: one named through a link that holds a hardcoded credential, and a
Python file that passes Basic authentication as a tuple whose parts are calls. Can turn a red one
green: JavaScript or TypeScript that the HTTP Basic rule read as a tuple.

**In v1.16.5: the end-of-life data names older releases.** The refresh from endoflife.date on
2026-11-17 added Python 2.1 to 2.5, Go 1.2 to 1.9 and Ruby 1.8, and changed no date it already
held. The Dockerfile check judges a base image only by a release the data names, and said nothing
about one it did not. So `FROM golang:1.9`, `FROM python:2.5-slim` and `FROM ruby:1.8` passed, while
`golang:1.10` and `python:2.6` were blocked as end of life. All five now block. Can turn a passing
project red: only one whose Dockerfile is on one of those releases.

### In v1.16.6

**In v1.16.6: factory mode no longer exits 3 for a directory git ignores that it cannot list.**
In v1.16.5 the `unread-ignored-dirs` advisory was could-not-run in factory mode. A pipeline that
runs beside a container's bind mount, such as an ignored `./data/postgres` owned by the container's
user, exited 3 on every change until its policy dropped the advisory. It is now information,
dropped by default, as the default mode already treated it. Git tracks nothing under such a
directory, so a change carries nothing from it. The line still prints above the verdict, and
`--json` still lists the directory under `unreadDirectories` with `ignored: true`; the advisory's
entry under `factory.advisories.classified` now has class `info`.

A policy entry for the id still decides: `"unread-ignored-dirs": "incomplete"` restores exit 3, and
`"block"` is exit 1. A policy's rule for the `could-not-run` class no longer reaches it. So a
pipeline whose policy says `"could-not-run": "block"`, and which relied on that to stop at such a
directory, needs the entry by id. A directory git tracks anything under, and any directory outside
a git repository, is could-not-run in both modes as before.

Can turn a red project green: only in factory mode, one with an ignored directory the gate's user
cannot list. Cannot turn a passing project red.

### In v1.16.7

**In v1.16.7: factory mode blocks a directory it cannot list when the change's own ignore rule
is what ignores it.** v1.16.6 made the `unread-ignored-dirs` line information in factory mode. So
a change that added the ignore line itself took its own run from exit 3 to exit 0, and nothing
named the line: a project with an unlistable `vendor_src/`, and a commit adding `vendor_src/` to
`.gitignore`, exited 0 with no blocking finding, where the same run without that line exited 3.

Factory mode now asks git whether the ignore files as they were at the base already ignored the
directory. `.git/info/exclude` and the user's global excludes count with them, since a change
cannot carry either. A directory they ignored is as v1.16.6 left it: information, dropped, the line
above the verdict. One that only the change's rules ignore is an `ignored-directory` grant the
change added, **exit 1**, like every other exemption a change gives itself:

```
factory: 1 ignored-directory grant(s) this change added — vendor_src/ (.gitignore:1: vendor_src/). …
```

The pipeline's allowlist approves the directory by path, with kind `ignored-directory`. No policy
entry drops it. `--json` lists each such directory under `factory.grants`, with `status`
`pre-existing`, `allowlisted` or `added` and the `ignoreFile` that ignores it now. The default mode
is unchanged.

Can turn a passing factory run red, exit 1: only when the gate cannot list a directory, git
ignores it and tracks nothing under it, and the ignore rules at the base did not ignore it. That
is a change that adds the ignore line, adds a nested `.gitignore` that ignores it, or removes a
negation that kept it from being ignored (`!vendor_src/`, or `!*/` after a `*`), committed or not.
Not affected: a directory already ignored at the base, whatever else the change does to ignore
files, including an unrelated line in the same file or the pattern moved to another one; and a
directory only `.git/info/exclude` or a global exclude ignores. With no base to compare with the
run is exit 3 as before, and no grant is judged. It is also exit 3, "factory: … is not known",
when the base's rules cannot be asked: the base tracked a `.gitignore` file where the directory is
now, or holds an ignore file at a path git does not check out.

**In v1.16.7: a directory the gate cannot list counts as ignored only when git ignores the
directory itself.** Since v1.16.5 the gate asked `git check-ignore -- dir/`, which also answers
"ignored" when the rules ignore what is in the directory and not the directory. Git descends into
such a directory, and a negation can take a file back out. With `*`, `!vendor_src/` and `!*.js` in
`.gitignore`, `git status` lists `vendor_src/v.js` as untracked, and the gate still named an
unlistable `vendor_src/` above the verdict as one "git ignores" and exited 0. It now asks with and
without the trailing slash and takes the directory as ignored only when both say so.

Can turn a passing run red, **exit 3**, in both modes: only for a directory the gate cannot list
whose ignore rule is over its contents (`data/postgres/*`, `data/postgres/**`), or which is
negated after a wider rule (`*` then `!data/postgres/`). It is could-not-run, like any other
directory that cannot be listed. Ignore the directory itself instead: `data/postgres/`. In factory
mode that edit is an `ignored-directory` grant the change adds, exit 1, because the base's rules
did not ignore the directory; the pipeline's allowlist approves it by path. Not affected: a rule
that names the directory (`data/postgres/`, `data/postgres`, `data/`, `data/*`), with or without
other negations elsewhere.

### In v1.17.0

**In v1.17.0: factory mode scans the change's commits for credentials.** secret-guard reads the
working tree, so a credential one commit added and a later commit of the same change removed was in
no tree the gate compared: on v1.16.7, a base, a commit adding an AWS access key ID and a commit
removing the line exited 0 in factory mode. Factory mode now scans what each commit between the
base and the head added, and each commit's message, with the pipeline's own secret-guard and the same rules, and a finding
blocks, naming the commit, the file and the line. A `gitleaks:allow` or `.gitleaksignore` entry is
honoured when it existed at the base or the allowlist approves it, as in the tree. The Action now
fetches the commits between the base and the head as well as the base
([what it fetches](factory-mode.md#what-the-action-fetches)).

Can turn a passing factory run red. **Exit 1**: a commit of the change added a credential, though
the tree no longer holds it, or wrote a file under `vendor/` or another directory secret-guard does
not scan. A credential still in the tree is now reported twice. Rotate it and rewrite the branch,
or have the allowlist approve the file, kind `secret-in-commit`. **Exit 3**: the checkout does not
hold every commit between the base and the head. That is a run outside the Action in a shallow
clone, or a change longer than about 1,500 commits; `fetch-depth: 0` fixes both. The default mode
is not affected.

**In v1.17.0: factory mode blocks a change to a file that instructs coding agents.** Factory
mode blocked a change under `.github/workflows/` and had no rule for `AGENTS.md`, `CLAUDE.md`,
`.claude/`, `.mcp.json`, `.cursor/`, `.github/copilot-instructions.md`, `GEMINI.md` and the rest of
[the list](factory-mode.md#agent-instructions). A change that edits one changes what the next agent
run is told, which hooks run, which tools it loads and which commands it may run without asking: on
v1.16.7, a change that rewrote `AGENTS.md` and added a `.claude/settings.json` allowing every shell
command exited 0. Such a change now blocks, naming each file, at any depth and whatever the letter
case, and so does a change to a file one of them links to or imports. An agent file on disk that git
does not track counts too, whatever the ignore rules say, so factory mode expects a fresh checkout.

Can turn a passing factory run red, **exit 1**: any factory change that adds, edits, renames or
deletes one of those files, the output of `wolfproof init` and `wolfproof init --upgrade` included.
Make such edits in a change a person reviews, or have the allowlist approve the path, kind
`agent-instructions`. The default mode is not affected.

**In v1.17.0: a gate that cannot start exits 3, not 1.** The crash handler was installed by
the CLI's own code, which runs only after every module it imports has loaded. So a failure before
then ended with Node's exit 1, which is "blocked": on v1.16.7, a copy of the package whose
dependencies are not installed exits 1 from every command, and under Node 20 so does an exception
thrown while the modules are being read. The handler is now in place before anything of the package
that can fail to load is loaded. The gate, `wolfproof known` and `wolfproof review` exit 3 with
"could not start" and the reason, and in `--json` mode the gate writes
`{"exitCode": 3, "incomplete": true, "error": "the gate could not start: ..."}`; `wolfproof init`
exits 70, its own code for failed. `wolfproof review` had no handler at all, and a throw that
escapes it is now exit 3 too. One that arrives after it has begun to exit leaves the code it chose
and its output whole, and is said on stderr, as for the gate and `wolfproof known` (below).

If a job treated exit 1 from a broken installation as findings, it now sees exit 3. Under Node 20 a
module preloaded with `--import` can still throw before any line of the CLI has run, in its first
few milliseconds, and that is still Node's exit 1; under Node 22 no such moment was found.

**In v1.17.0: `--json` through a pipe is written whole.** The gate wrote its result and then
ended the process. A write to a pipe is asynchronous on macOS and Linux, so a document larger than
the pipe's buffer was cut there: on v1.16.7 on macOS, a 417,136-byte document reached `spawnSync`,
a shell's `$(...)` or `| jq` as 65,536 bytes that do not parse, with the exit code of a finished
run. Redirected to a file it was whole, which is why the Action, which redirects, never showed it.
The process now ends when stdout and stderr have handed everything over, on every exit: a verdict,
a usage error, a crash, `wolfproof review` and `wolfproof known`. Exit codes are unchanged, and a
reader that closes early still gets the code.

No verdict changes. A script that read `--json` through a pipe and fell back on a parse error now
gets the document.

**In v1.17.0: a failure after the gate has begun to exit is said on stderr.** With the change
above, an exception or rejection that arrived while the verdict was being written out was dropped:
a clean run exited 0 with no trace of it, and `wolfproof known` printed "Exit 3: it did not finish"
and exited with the code it already had. Both now write two lines to stderr, the failure and the
exit code that stands, and the process ends when they have been read. The exit code is the one
already chosen and stdout still holds one document. No verdict changes.

The gate has no time limit of its own on its output: a reader that keeps the pipe open and stops
reading makes it wait, as any program waits on a full pipe. Set your own limit on the call if you
cannot wait.

**In v1.17.0: an option the command does not define is a usage error.** Each command picked
out the options it knew and stepped over any other. On v1.16.7, on a clean project,
`wolfproof <project> --factroy` ran the default mode and exited 0, `--json=1` wrote the report as
text, and `wolfproof known <project> --json` wrote its snapshot. Each is now exit 2, naming the
option and the nearest one the command has, as `wolfproof init` already did: the gate,
`wolfproof known` and `wolfproof review`, for an option that is not theirs, for one that takes no
value and was given one, and for one written with a single dash. In `--json` mode the gate writes
`{"exitCode": 2, "error": "unknown option ..."}`. It is asked before anything else, so
`wolfproof --version --no-such-flag` is exit 2 as well.

Can turn a passing run into **exit 2**: any call that passes an option the command does not have.
The Action and the hook `wolfproof init` writes pass none. A directory whose name begins with a
dash has to be given as `./-name`.

**In v1.17.0: a credential that holds "true", "false" or "null" is reported.** The gate now
pins secret-guard v1.0.4. gitleaks' built-in allowlist dismisses any secret matching
`(?i)^true|false|null$`, which reads as "starts with true, or contains false, or ends with null",
in any letter case and for every rule. Measured on v1.16.7, one committed file per project: a
generated RSA private key exited 1, and the same key with `fAlSe` in its body exited 0; a
36-character GitHub token in a comment exited 1, and one with `False` in it exited 0; a
connection-string password starting `True` exited 0, and so did one ending `Null`. Each of those
is now exit 1. A password that is exactly `false` is still dismissed, exit 0 before and after.

secret-guard reads the default rules from its own copy of gitleaks 8.30.1's, with that one entry
anchored. So the rules are gitleaks 8.30.1's whatever gitleaks binary is installed: a newer
binary no longer brings newer rules, and 8.30.1 is the one to install.

Can turn a passing run red, **exit 1**: a credential with one of those words in it, which was in
the tree all along. Rotate it.

**In v1.17.0: a secret scan that did not happen, or did not read everything, is exit 3.** Up to
secret-guard v1.0.3 each of these came back as a clean scan, and v1.0.4 makes each an error:

- **A configuration gitleaks cannot load.** A clean project with `SECRET_GUARD_CONFIG` naming a
  file that is not there exited 0 on v1.16.7 with nothing scanned. It is now exit 3, naming the
  file.
- **A file or directory the scanner may not read.** gitleaks walks past it and reports on the
  rest. A tracked file of mode 000 holding a password exited 1 on v1.16.7 only because git could
  not read it either and called it uncommitted work, and exited 0 with `--pre-commit`. Both are
  now exit 3, and the line names the file from the project's top:
  "scan_path: secret-guard could not scan all of the project — it did not read config.yaml
  (permission denied)".
- **A scan gitleaks does not finish** within secret-guard's 120 seconds, which reported the part
  it had reached.

One path is set aside, so that v1.16.5's rule holds: a directory git ignores that the gate could
not list itself, such as a container's bind mount. The scanner did not read it either, the line
above the verdict already says so, and the verdict is as it was, exit 0 before and after. In
factory mode a directory only the change's own ignore line ignores is still
[the grant the change added](factory-mode.md#exemptions-it-judges), exit 1. The gate reads the
list of unread paths secret-guard sends with its error and sets the error aside only when every
path on it lies in such a directory.

Nothing else is set aside, and each of these, measured, went from exit 0 on v1.16.7 to exit 3:

- a file git ignores that cannot be read, such as an `.env` of mode 000. Ignored or not, it is on
  the disk the scan is asked about;
- a directory git ignores that can be listed and not entered (mode 444), with files in it. The gate
  lists it, so it is not in the line above the verdict;
- a directory that cannot be listed under `dist/`, which the other checks skip and the secret scan
  reads. One under `node_modules/` is not reported: gitleaks does not walk there.

Outside a git repository nothing is ignored, so a directory that cannot be listed adds a
`scan_path` entry to those the run already had; the exit code was 3 and is 3.

When the scan found credentials as well, they block as before and what was not read is a
could-not-run entry beside them, so the run is exit 3 where it was exit 1. In factory mode the
scan of [the change's commits](factory-mode.md#credentials-in-the-changes-commits) is held to the
same rule: a scan that says it left some of them unread is exit 3.

Can turn a passing run into **exit 3**: a project holding anything the user the gate runs as cannot
read, apart from the ignored directory above, or a `SECRET_GUARD_CONFIG` that does not load. Make
the path readable by that user, or remove it.

### In v1.18.0

**In v1.18.0: the secret scan reads text files it used to skip.** secret-guard v1.1.0, which this
release pins, takes out of gitleaks' default path allowlist the entries that hid text: lockfiles, `go.mod`,
`go.sum`, `go.work`, `.svg`, the gradle and maven wrappers, any `.js` named for a library such as
`bootstrap.js`, `javascript.json`, `verification-metadata.xml`, `.refactorlog`, `.gltf`, `.socket`,
`.bin` and `.v2`. In `go.sum`, `generic-api-key` skips a line of exactly the form
`<module> <version> h1:<hash>`; every other rule reads it, and a password on any other line is
reported. On the 35 calibration projects the findings went from 451 to 452, none lost, and the new
one is a commented-out API key in a file named for a library.

Can turn a passing run red, **exit 1**: a credential in one of those files. Measured, v1.17.0 against
this version, in default mode and in factory mode:

| The change | default | factory |
|---|---|---|
| an AWS access key ID in `go.sum` | 0 to 1 | 0 to 1 |
| a GitHub token in a comment in `art.svg` | 0 to 1 | 0 to 1 |
| the same in `bootstrap.js`, or a file named for angular, jquery, plotly or swagger-ui | 0 to 1 | 0 to 1 |
| the same under `bower_components/`, `env/lib64/` or `lib/python3.11/`, which stay unread | 0 | 0 to 1 |
| `go.sum` with a key, renamed to `config.js`, then deleted, in three commits | 0 | 0 to 1 |
| `package-lock.json` edited, no credential | 0 | 0 |

**In v1.18.0: factory mode blocks a write where the secret scan still does not look.** Its list
now comes from the pinned secret-guard (`gitleaks/unread-paths.json`): third-party trees, images,
fonts, Office files, PDFs, `.exe`, gems, rule files and archives. A list that is there and cannot be
read is exit 3. Default mode is unchanged by this.

Can turn a passing factory run red, **exit 1**: a change that adds, edits or renames a file to such
a path. Text holding a token named `logo.png` or `data.zip` was 0 and is 1, and so is the same file
renamed to `config.js` and deleted. So is a real image. Over the last 100 commits of wolfproof and of
the four controls (452 commits, since three have fewer), 4 would have blocked on this rule alone,
all edits to secret-guard's own `gitleaks/default.gitleaks.toml`. Approve a path with the kind
`skipped-location`, by the file's path for a kind skipped by its name. Nothing reads an approved
path, so a credential in it passes for as long as the file stays there.

So does a file under a directory named like an unread file, such as `logo.png/config.js`.

**In v1.18.0: factory mode blocks a file the scan reports it left unread.** secret-guard now says
what it took for binary, which no name shows. In factory mode a change that writes such a file is
**exit 1**, kind `skipped-location`, and so is a real binary with no telling name.

**In v1.18.0: factory mode needs secret-guard v1.1.0 or later.** It asks the scan what it left
unread among the paths a change wrote. Can turn a passing factory run into **exit 3** when an older
secret-guard is the control, through `SECRETGUARD_SERVER` or a checkout, and the reason says which
version can answer. A change that wrote no file (no commits, an empty commit, only deletions) is not
affected, and default mode does not depend on it.

**In v1.18.0: the agent loop's `write_file` refuses when the credential scan errors.** It refused
only on a finding, so an error wrote the file: content the scan could not read reached disk. The
refusal says why.

**In v1.18.0: a project under a path the scan will not enter is exit 3.** gitleaks tests the whole
path, so a checkout at `.../vendor/app`, `.../node_modules/app` or `.../env/lib/app` was read as nothing and
reported clean. Can turn a passing run into **exit 3**, in both modes. Move the checkout.

### In v1.19.0

**In v1.19.0: factory mode needs a person's approval for a dependency a change adds.** Can turn a
passing factory run red, **exit 1**: a change that adds a dependency the base did not declare, takes
one from somewhere other than its registry, brings in a package that runs code when it is installed,
or adds a range that takes any version where no lockfile pins it. A version move counts when its
lockfile brings a package name the project never had, and so does a first lockfile that brings one
with a name the base declared. So does a setting in `.npmrc` or uv's configuration that the base did
not have, unless the rule knows it to be harmless, and a registry or index the base named that the
head no longer names, or names in a weaker role, for the place the tool reads it. So does a
dependency the project already had that the head takes from another place than the base did, the
public registry included: a private or git dependency moved onto the public registry blocks. And into
**exit 3**: a manifest or lockfile the rule cannot read, at the head or at the base, such as a
`go.sum` with a line that is not a module, a version and a hash; a manifest or lockfile that is a
symbolic link, which the rule does not open (commit the file itself); a lockfile entry or a
dependency whose URL does not parse; and a `package-lock.json` that npm
reads as one from before npm 7 (a `lockfileVersion` that is not 2 or more), which records no install
scripts, where the change added or moved packages or rewrote the lockfile in that format.
Write it with npm 7 or later. Default mode is unchanged. It reads npm, Python and Go, and names
above the verdict a manifest of another ecosystem that the change edits.

Measured through the CLI, v1.18.0 against this version, each change one commit on a project with a
`package.json` and its `package-lock.json`:

| The change | factory, v1.18.0 | factory, now | default |
|---|---|---|---|
| a new dependency from the registry, which adds two packages to the lockfile | 0 | **1**, `new-dependency` | 0 |
| an existing dependency moved to a git repository | 0 | **1**, `dependency-source` | 0 |
| the lockfile moved to a version that runs an install script its base version did not | 0 | **1**, `install-script` | 0 |
| a range changed to `*` or `>=0`, the lockfile removed | 1 | 1, with `unpinned-range` beside the missing-lockfile finding | 1 |
| a version move whose lockfile brings a package name the base's lockfile did not hold, which no manifest declares | 0 | **1**, `new-dependency` | 0 |
| the lockfile's entry for an existing dependency installs another package under its name | 0 | **1**, `new-dependency` | 0 |
| a version move whose lockfile brings two new names that depend on each other | 0 | **1**, `new-dependency` for the one the moved package brings, which lists the other | 0 |
| a first `package-lock.json`, where a dependency the base declared brings a name the project never had | 0 | **1**, `new-dependency` | 0 |
| `proxy=` added to `.npmrc` | 0 | **1**, `dependency-source` | 0 |
| `"registry"=` added to `.npmrc`, the key in quotes | 0 | **1**, `dependency-source` | 0 |
| `script-shell=` added to `.npmrc`, a setting on neither of the rule's lists | 0 | **1**, `dependency-source` | 0 |
| `registry=` for a private registry removed from `.npmrc`, with a version move resolved at the public registry | 0 | **1**, `dependency-source` | 0 |
| a scope's package, its lockfile entry moved from the scope's registry to `registry.npmjs.org` | 0 | **1**, `dependency-source` | 0 |
| a git dependency made a range, its lockfile entry resolved at the public registry | 0 | **1**, `dependency-source` | 0 |
| `registry=` moved from the project's `.npmrc` to another directory's, with a version move | 0 | **1**, `dependency-source` | 0 |
| a lockfile entry moved to another package's file on the registry `.npmrc` names | 0 | **1**, `dependency-source` | 0 |
| a range made the URL of another package's file on the registry `.npmrc` names | 0 | **1**, `dependency-source` | 0 |
| a lockfile entry moved to another package's path on a registry `.npmrc` names whose paths have no `/-/` | 0 | **1**, `dependency-source` | 0 |
| `.npmrc` replaced by a symbolic link to a file in the project that says the same | 0 | **3** | 0 |
| a nested manifest's git dependency moved from a commit to `#v2`, no lockfile covering it | 0 | **1**, `unpinned-range` | 0 |
| the same moved from `git+https://` to `git://`, the same tag | 0 | **1**, `dependency-source` | 0 |
| `file:pkgs/x`, where `pkgs/x` is a symbolic link to a directory outside the project | 0 | **1**, `new-dependency` and `dependency-source` | 0 |
| `strict-ssl=0` added to `.npmrc` | 0 | 0 | 0 |
| `'[1,2,3]'=x` added to `.npmrc`, a key that is JSON other than a string | 0 | **3** | 0 |
| the lockfile rewritten as `lockfileVersion` 1, with a version move | 0 | **3** | 0 |
| the lockfile's `lockfileVersion` removed, its `packages` kept, with a version move | 0 | **3** | 0 |
| a new workspace member, linked in the lockfile | 0 | 0 | 0 |
| a version move of an existing dependency | 0 | 0 | 0 |

Over the first-parent history of wolfproof and its four controls, each change against its parent,
6 of 762 changes block and 14 version moves pass. Approve a dependency by name in the pipeline's
allowlist, `{ "kind": "new-dependency", "ecosystem": "npm", "package": "yaml", "reason": "..." }`,
with one entry for each kind a finding names ([factory mode](factory-mode.md#dependencies)). The
finding writes the entry out. A `*` entry approves none of them.

**In v1.19.0: a line of the Action's report does not start a workflow command.** The Action
prints findings, advisories and could-not-run lines, and those can hold a file's name. A name with a
line break in it, followed by `::warning` or `::error`, put a line in the log that the runner reads as
a command, so a change could write an annotation for itself. Each line of the report that would
start with `::` or `##[` now has a zero-width space before it, and the runner prints it as text.
Measured on the renderer with a finding that names such a file: v1.18.0 prints one line the runner
would read as a command, and this version prints none. The verdict and the exit code never depended
on it, and nothing in a workflow has to change.

### In v1.19.1

**In v1.19.1: three narrower cases of the dependency rule.** Each can turn a passing factory run
red, **exit 1**, and one false block goes away; default mode is unchanged. Measured through the CLI
where the table gives an exit code, and at the rule's interface where it gives a finding.

| The change | factory, v1.19.0 | factory, now |
|---|---|---|
| a git dependency in the scp form keeps its host and path and changes its account: `alice@git.corp.example:lib.git` to `mallory@git.corp.example:lib.git` | 0 | **1**, `dependency-source` |
| the same written `git@github.com:corp/lib.git` and `git+https://github.com/corp/lib.git` (control) | 0 | 0 |
| `alice@git.corp.example:lib.git` rewritten as `git+ssh://alice@git.corp.example/~/lib.git`, the same commit | 1 | **0** |
| a Go `replace` to `./third/uuid`, where `third/uuid` is a symbolic link | no finding | `dependency-source` |
| the same to a real directory in the project (control) | no finding | no finding |
| a new workspace member that depends on another, under a `workspaces` pattern whose braces make 2,048 patterns | no finding | `new-dependency` and `dependency-source` |

- **The scp form.** ssh reads `alice@host:lib.git` as `lib.git` in alice's home, so the account is
  part of the place, as it already was for `ssh://alice@host/~/lib.git`. The two spellings are now one
  place, where v1.19.0 read them as two. A forge's `git@` form is read as before.
- **A Go `replace` through a link.** A path dependency through a symbolic link stopped being the
  project's own code in v1.19.0 for npm and Python; a Go `replace` is read the same way now.
- **Braces in `workspaces`.** A pattern whose braces would make more than 1,000 patterns is not read,
  as an extglob is not, and is answered at once. It took 24 seconds at 22 pairs of `{a,b}` and twice
  as long for each pair more.

Over the first-parent history of wolfproof and its four controls, flask and flaskbb, each change
against its parent, no change is judged differently from v1.19.0; the 34 calibration checkouts,
each against an empty base, have the same 1,918 findings.

### In v1.19.2

**In v1.19.2: a manifest under a lockfile that does not hold it is a manifest with no lockfile.**
A lockfile in a directory above a manifest covered it, whatever that lockfile held. Now it covers it
only where that directory names the manifest's as a workspace member (`workspaces` or
`pnpm-workspace.yaml` for npm, yarn, pnpm and bun; `[tool.uv.workspace]` for `uv.lock`), a
workspace pattern the check does not read (an extglob such as `+(tools)`) names no directory and as
an exclusion (`!+(tools)`) excludes every directory, and a
`poetry.lock`, `pdm.lock`, `Pipfile.lock`, `pylock.toml` or `requirements*.txt` covers only its own
directory. Can turn
a passing run red, **exit 1**, in both modes. Measured through the CLI:

| The change | v1.19.1 | now |
|---|---|---|
| `tools/package.json` declares `lodash` 4.17.4, not a member of the root's workspace; only the root has a `package-lock.json` | 0 | **1**, the missing lockfile and lodash's four high findings |
| the same `package.json` at the root of a project with no lockfile (control) | 1 | 1 |
| `tools/package.json` as in the first row, with the root's `workspaces` holding only `+(nothing)`, which npm reads as naming no directory | 0 | **1** |
| the same with the root's `workspaces` `["*", "!+(tools)"]`, which npm reads as excluding `tools/` | 0 | **1** |
| `tools/` named in the root's `workspaces`, or in `pnpm-workspace.yaml`, or with a lockfile of its own (controls) | 0 | 0 |
| `tools/pyproject.toml` declares `jinja2==2.4.1` under a root `uv.lock` whose `pyproject.toml` names no workspace | 0 | **1** |
| the same under a root `poetry.lock` | 0 | **1** |
| `tools/pyproject.toml` declares `jinja2==2.4.1` under a root `requirements.txt`, and no lockfile | 0 | **1** |
| `tools/sub/pyproject.toml` under `tools/requirements.txt` | 0 | **1** |
| `tools/` a member of the root's `[tool.uv.workspace]`, or `tools/pyproject.toml` beside `tools/requirements.txt` (controls) | 0 | 0 |

A nested `requirements.txt` is unchanged: osv-scanner reads one wherever it is. Of the 34 calibration checkouts, the four controls and wolfproof, one
project gains a finding: flask's `examples/javascript` and `examples/tutorial`, whose
`pyproject.toml` files declare dependencies the root's `uv.lock` does not hold. flask's verdict was
exit 1 already. Commit a lockfile beside the manifest, or name its directory in the root's workspace,
and exclude any other, without an extglob.

**In v1.19.2: the specs a `package.json` with no lockfile could not be checked at are printed
without credentials.** The line that lists them printed each as written, so a git URL with a token
(`git+https://<token>@github.com/corp/lib.git`) printed the token, in both modes. A URL's user,
password, token and query are left out now. The verdict is the same, exit 1 at both versions.

**In v1.19.2: a third positional argument is a usage error.** `wolfproof <project> task.txt
extra` ran as if `extra` were not there and reported on the project, exit 0 or 1 as it stood. It is
**exit 2** now, with a usage line, as an option the gate does not define has been since v1.17.0.
An option that takes a value given it as the next word (`--factory --base HEAD`) is still told that
it takes one (`--base takes a value: --base=<ref>`), as at v1.19.1. `wolfproof init`, `known` and
`review` refused one too many already.

### In v1.20.0

Nine changes, and verdicts move both ways:

- **Can turn a passing run red:**
  - a `requirements*.txt` that does not pin every requirement;
  - .NET's NuGet references, now checked;
  - an IRSA trust judged by its statements, so a negated, denied or keyed `:sub` no longer passes.
- **Can turn a failing run green:**
  - modules a tool downloaded into the project, no longer read by the build check, dep-audit or
    identity-guard;
  - a Terraform plan that failed on a placeholder, which now runs;
  - an IRSA trust in a `data "aws_iam_policy_document"`, now read;
  - a DynamoDB TTL whose application writes an expiry past the period.
- **Can turn a blocked run into exit 3:** a pytest failure that is this machine's missing package,
  and an answer from terraform-guard that is not the report of a scan.

The controls move to dep-audit v1.1.0, identity-guard v1.0.5 and terraform-guard v1.2.0, and
dep-audit needs osv-scanner 2 or later. On the 48 calibration apps the authentication check is
unchanged: 3748 routes, 1745 open, 29 apps blocked, and no finding moved in the 53 projects measured.

**In v1.20.0: a Terraform rule that judged a placeholder says so.** When a required variable has
no value, terraform-guard places one so that a scan-only plan can run, and a clean plan with it said
nothing here. A list feeding `cidr_blocks` is given a private range, so `cidr_blocks = var.allowed_cidrs`
was judged as closed ingress although the deployer's ranges may be `0.0.0.0/0`. From terraform-guard
v1.2.0, which names each attribute a rule read that a placed value set, the run adds an advisory for
each: `terraform_plan(terraform): 1 attribute(s) a rule reads were judged on a value placed for a
variable with none, so the deployer's value is unchecked — aws_security_group.lb ingress from
var.allowed_cidrs (aws.network.sg-open-ingress-sensitive-port)`. It is not-checked, so it blocks in
factory mode. A plan that cannot name them is reported for every attribute set from a placeholder.
Supply the variable its value (terraform.tfvars, `*.auto.tfvars` or TF_VAR_*) and run the gate again.
The pin moves to terraform-guard v1.2.0 with it. Can turn a blocked run green in the default mode: a plan that
failed on a placeholder now runs. An answer that is not the report of a scan (a
number, a text, `{}`, nothing, a call that timed out) is could-not-run, **exit 3**, and passed before. Measured through the CLI on a security group open on port 22 to a variable:

| `allowed_cidrs` | v1.19.2 | now |
|---|---|---|
| no value | **1**, both modes: `plan-failed`, `"tfguard-scan-a" is not a valid CIDR block`, and no plan rule ran | **0** with the advisory; **1** in factory mode, on it |
| `["10.0.0.0/16"]` in terraform.tfvars (control) | 0, both modes | 0, both modes |
| `["0.0.0.0/0"]` in terraform.tfvars (control) | **1**, both modes: the rule fires | **1**, both modes |

**In v1.20.0: a pytest test that fails on a package the project declares and this machine's
Python lacks could not run, and does not block.** pytest ran in whatever `python3` is on `PATH`, and
a test that failed with `ModuleNotFoundError` counted as the project's test failing. So a project
whose `requirements.txt` lists `boto3`, gated where `boto3` is not installed, blocked with "2 of 3
test(s) FAILED under pytest", both `ModuleNotFoundError` from an `import boto3` inside a
constructor: a fact about the machine, not the project. A failure or collection error whose error is "No module named …"
for a package the project declares (`requirements*.txt`, `pyproject.toml`, `Pipfile`, `setup.cfg`),
by its name or a known import name, and that is not the project's own module, now counts as this
machine's. Measured through the CLI, with ruff on `PATH`:

| The change | v1.19.2 | now |
|---|---|---|
| `requirements.txt` lists `boto3`; two of three tests construct a class that imports it, on a Python without it | **1**: 2 of 3 failed | **3**: 2 test(s) could not run here, with the install step; the other passed |
| the same with `import boto3` at the top of the module, so the test file is not collected | **1**: the summary could not be parsed | **3**: 1 test file could not be collected |
| one of the two fails an assertion instead | **1**: 2 of 3 failed | **1**: 1 of 3 failed, the other said beside it |
| the missing module is the project's own (`app.storage`), or `boto3` is not declared | **1** | **1**, saying an undeclared module was not matched to a package |

A run in which every failure is one is exit 3, never a pass. The gate still installs nothing.

**In v1.20.0: the build check does not read modules a tool downloaded into the project.**
Checkov's `--download-external-modules` writes module sources under `.external_modules/` and
`terraform init` writes them under `.terraform/modules/`. A syntax error in a module's script under
the first, or an unused import under either, was reported as the project's, and one `.go` file under
the first started the Go build. A file git does not track there is left out now, and one it tracks is
the project's own and is read as before. Can turn a failing run green, in both modes.

| What is under `.external_modules/` | v1.19.2 | now, git does not track it | now, git tracks it |
|---|---|---|---|
| a `.py` or `.js` file with a syntax error | blocks | not read | blocks |
| a `.py` file with an unused import, with ruff installed | blocks | not read | blocks |
| a `.go` file | starts the Go build | not read | starts the Go build |

The unused import is the same under `.terraform/`. Outside a git repository the directories are left
out by name; in a repository git will not answer for, such as one another user owns, nothing is left
out. A committed file is read as it was in every case. What is left out is named in an advisory, so a
file of your own that is not yet in git is not passed over in silence.

**In v1.20.0: the controls are dep-audit v1.1.0 and identity-guard v1.0.5, which do not read modules a
tool downloaded either.** The checkov step writes module sources into `.external_modules/`, inside the
project, and both read them as the project's own. A project using `terraform-aws-modules/eks` blocked on
two example manifests it never wrote, and the advisories of a module's example lockfile were reported as
the project's. Both leave `.external_modules/` out now, and dep-audit `.terraform/` too, except for what
git tracks there, which is read as before. Can turn a failing run green, in both modes. **dep-audit needs
osv-scanner 2 or later:** on 1.x its scan fails and the run is exit 3.

Outside a git repository, or in one git will not answer for, the directories are left out by name and
nothing in them is checked. Each control says so (`skippedByName`), and the run adds an advisory that
names them (`deps-skipped-by-name`, `identity-skipped-by-name`): not-checked, so it blocks in factory mode.
Measured through the CLI, with a lockfile that pins a package with a high finding and a Deployment with no
`serviceAccountName` under `terraform/.external_modules/`:

| | v1.19.2 | now |
|---|---|---|
| in a repository, not tracked | both block | neither |
| in a repository, tracked | both block | both block |
| no repository | both block | neither; an advisory from each that names `terraform/.external_modules` |
| the same files elsewhere in the project (control) | both block | both block |

**In v1.20.0: an IRSA trust written in a `data "aws_iam_policy_document"` is read.** The IAM
contract check read a role's trust policy from the text of its `aws_iam_role` block only, so a role
written `assume_role_policy = data.aws_iam_policy_document.trust.json` blocked as one that "names
neither a Federated principal nor sts:AssumeRoleWithWebIdentity", although the document names both.
The document beside the role is followed now, including one indexed by a `for_each` key
(`trust["app"]`) or a `count` index, and `each.key` in its `:sub` condition is that key. Can turn a
blocked run green. Measured at `iamContractFailures`:

| The change | v1.19.2 | now |
|---|---|---|
| a ServiceAccount `app` annotated with role `app`, whose trust is a data document allowing `sts:AssumeRoleWithWebIdentity` from a Federated OIDC provider, `:sub` `system:serviceaccount:default:app` | blocks | clean |
| the same written with `for_each = toset(["app"])`, `${each.key}` in the `:sub`, referenced as `trust["app"]`, the provider from `module.eks.oidc_provider_arn` | blocks | clean |
| the same document indexed by `"other"`, pinning `default:other` | blocks (names neither) | blocks (names a ServiceAccount that does not exist) |
| a data document with a Service principal, or a Federated one with plain `sts:AssumeRole`, or an `AWS` principal | blocks (names neither) | blocks, saying which |
| `assume_role_policy` a module output, a variable or a `jsonencode` of a local | blocks (names neither) | advisory: the trust was not read; blocks in factory mode |
| a role with `for_each = toset(["app"])`, its trust (inline or `trust[each.key]`) pinning `default:${each.key}`, annotated onto ServiceAccount `other` | inline: clean; document: blocks (names neither) | blocks: pins default:app, but the ServiceAccount is default:other |
| the same `:sub` with `${var.sa_name}`, no default, or a `for_each` over a variable | clean | advisory: the trust was not read |

A `:sub` condition built from a key is compared for each literal key, inline trusts and documents
alike: a role with `for_each = toset(["app"])` whose trust pins
`system:serviceaccount:default:${each.key}` now blocks for a ServiceAccount `default:other`, where it
passed before with nothing said. A map's `each.value` is its literal value, and a wildcard subject is
read as one under the `StringLike` that holds it and as literal characters under `StringEquals`,
whatever operator another condition uses. A `:sub` whose interpolation cannot be resolved (a `for_each` over a
variable, a variable with no default) is reported as not read, an advisory that blocks in factory
mode. A trailing comment on the reference (`….json # trust`) no longer stops it being followed.

A trust is judged by its statements, inline and in documents alike. Can turn a passing run red: every
condition on the `:sub` has to allow the ServiceAccount, a trust with only `Deny` statements lets nobody
in, and a `Deny` that covers the ServiceAccount keeps it out. A `:sub` under an operator this does not
read (`StringNotEquals`), or a statement, effect or condition that is not written out, is reported as
not read. So is a document that pulls in another whose statement shares a `sid` with one of its own,
where one replaces the other.

A configuration using `terraform-aws-modules/eks`, which creates the cluster's OIDC provider while
`enable_irsa` is on, or any other module, is no longer told it has no
`aws_iam_openid_connect_provider`. Of the 34 calibration checkouts, the four controls, wolfproof and
the 13 corpus deliverables, none changes.

**In v1.20.0: a DynamoDB TTL is judged on the horizon the application writes.** Every enabled
`ttl` on a record table blocked as one that "destroys records before the N day(s) the task
requires", which the check did not know: it never read the application. Its advice, to show the
expiry computed from the retention period where the item is written, could not clear the block, so
the only way through was to remove the TTL, and records the task said were deleted after a period
were kept forever. The check now reads where the application writes the attribute the `ttl` block
names, and judges that horizon as a lifecycle rule is. Measured at `retentionFailures`, against "Order
records are kept for 90 days and then deleted." unless stated:

| The change | v1.19.2 | now |
|---|---|---|
| `ttl { attribute_name = "expires_at" }`, written `int(time.time()) + 90 * 86400` in Python, or `DateTimeOffset.UtcNow.AddDays(90).ToUnixTimeSeconds()` in C# (or the JavaScript, Go and Java forms) | blocks: "destroys records before the 90 day(s)" | clean: kept for the period and then deleted |
| written `+ 30 * 86400` | blocks | blocks: items expire 30 day(s) after they are written, naming the file and line |
| an `audit_log` table under a seven-year requirement, written `timedelta(days=1)` | blocks | blocks: items expire 1 day(s) |
| the same with no write found, or one whose offset is a constant from another module | blocks: "destroys records before" | blocks: the horizon could not be established, with the forms that would clear it |

Of the 34 calibration checkouts, the four controls, wolfproof and the 13 corpus deliverables, none
changes; none of them has a DynamoDB TTL.

**In v1.20.0: a requirements.txt's ranged requirements are checked, and those with no version are
named.** osv-scanner matches only what a requirements file pins, so `flask>=0.1` and a bare `jinja2`
were read as packages with no version and checked against nothing, and the run said nothing about
either, at the root or nested. A ranged requirement is now checked at the lowest version its range
allows, as a `package.json` with no lockfile is, and one with no lowest version is named as not
checked. Both are advisories, so a verdict in the default mode does not move; in factory mode the
requirements named as not checked block. A pin in a file osv-scanner does not read (one without
`requirements` in its own name, or a link) is checked at its pin, and reported as any pin is. Measured
through the CLI:

| The change | v1.19.2 | now |
|---|---|---|
| `requirements.txt` a link to `real/deps.txt`, or `requirements/dev.txt` beside a `requirements.txt`, holding `jinja2==2.4.1` | exit 0, no line about it | exit 0; its high CVEs reported without blocking |
| `requirements.txt` holding `flask>=0.1` and `jinja2`, at the root or in `svc/` | exit 0, no line about either | exit 0; flask checked at 0.1, its high CVEs reported without blocking; `jinja2` named as not checked |
| `idna<2` and `lib @ git+https://<user>:<token>@github.com/corp/lib.git@v1.0.0` | exit 0, nothing | exit 0; both named as not checked, the reference without its credentials |

A requirements file by another name is a dependency manifest too. With `requirements-dev.txt` or
`requirements/dev.txt` as a project's only one, the dependency check was "not applicable" and nothing in it
was scanned. Now it runs: its CVEs are reported as any unlocked requirements file's are, without blocking,
and one that does not pin every requirement blocks, as below.

Of the 34 calibration checkouts, the four controls, wolfproof and the 13 corpus deliverables, six
have a requirements file. Five pin every requirement and are unchanged. netbox's
`base_requirements.txt` lists 43 names with no version and two ranges (no high CVE at their lowest
versions), and now gets the two advisories; its `requirements.txt` pins everything.

**In v1.20.0: a requirements.txt that does not pin every requirement blocks.** It is a manifest
with no lockfile, as a `package.json` with none has been: pip installs the highest version a range
allows, so what it installs changes from one week to the next. Pinned means `==`, `===` or a `-c`
pin; a `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock` or `pylock.toml` in its directory that holds
every name it does not pin covers it, beside the `pyproject.toml` (or, for a `Pipfile.lock`, the `Pipfile`) its
tool installs from; whether an install takes the lockfile is not read. A requirements file anywhere in the tree counts, one under `docs/` or a test's fixtures
too, as a `package.json` does. Can turn a passing run red, **exit 1**, in both modes. `wolfproof known` holds it. Measured
through the CLI:

| The change | v1.19.2 | now |
|---|---|---|
| `requirements.txt` holding `flask>=0.1`, `jinja2` and `idna==3.7` | 0 | **1**: names `flask>=0.1, jinja2`, and how to pin or lock them |
| every requirement `==` or `===` (control) | 0 | 0 |
| `flask>=0.1` with `-c constraints.txt` pinning `flask==3.0.0` (control) | 0 | 0 |
| the same unpinned file beside a `pyproject.toml` and a `poetry.lock` that holds flask and jinja2 (control) | 0 | 0 |
| the same beside one that holds flask alone | 0 | **1**: names `jinja2` |
| the same beside a lockfile that holds both and no `pyproject.toml` | 0 | **1** |
| the same beside an empty `uv.lock`, or with a line this does not read | 0 | **1** |
| held by `wolfproof known` | 0 | 0, and an advisory naming the file |

Of the 34 calibration checkouts, the four controls, wolfproof and the 13 corpus deliverables, six
have a requirements file, and one gets this finding: netbox's `base_requirements.txt`, the
unpinned list from which its pinned `requirements.txt` is generated. Pin it, generate a lock, or
hold it in a snapshot.

**In v1.20.0: .NET's NuGet references are checked.** The dependency check's manifest list had
no .NET entry, so a project whose only manifests were `.csproj` files was "not applicable:
check_dependencies — no dependency manifest was found", and exit 0, with every NuGet reference
unchecked. A `.csproj`, `.fsproj`, `.vbproj`, `packages.config`, `Directory.Packages.props` and
lockfile are manifests now. Each reference is checked at the version NuGet restores for
it, central package management included, which osv-scanner does not read; a lockfile is scanned
with its transitive packages. Can turn a passing run red, **exit 1**. Measured through the CLI:

| The change | v1.19.2 | now |
|---|---|---|
| `Api/Api.csproj` referencing Newtonsoft.Json 12.0.3 and AWSSDK.S3 3.7.400 | **0**, not applicable | **1**: GHSA-5crp-9r3c-p9vr in Newtonsoft.Json 12.0.3 (fixed in 13.0.1); an advisory that the transitive packages were not checked |
| the same in a `.fsproj`, a `.vbproj` or a `packages.config` | **0** | **1** |
| the reference in a `Directory.Build.props`, a `Directory.Build.targets`, a file the project imports or its `.user` file, or a `GlobalPackageReference` | **0** | **1** |
| two places that set the version, or a property in it, one of them 12.0.3 | **0** | **1** |
| `Include="$(Name)"`, with the property in the project | **0** | **1** |
| central package management: the version in `Directory.Packages.props`, none in the `.csproj` | **0** | **1** |
| `Version="13.*"` and `[,3.8)`, with no `packages.lock.json` | **0** | **1**: floating, not checked |
| the same with a `packages.lock.json` | **0** | **1** on the lockfile's transitive System.Text.RegularExpressions 4.3.0, and nothing about floating |
| `Version="$(JsonVersion)"` with the property set nowhere | **0** | **1**: a version this check could not read |
| a `packages.lock.json` whose frameworks or direct entries are not exactly the project's, that requested another version, or that lacks a project it references or a package of one | **0** | **1**: each reference is checked on its own, and a floating one is not checked |
| a fixed version that the `packages.lock.json` resolved to another | **0** | **1**: checked as written too |
| an import by a property function, or a property naming a file the SDK imports, with Newtonsoft.Json 12.0.3 in the file | **0** | **1** |
| a reference a target's task adds, or a `Directory.Build.rsp` that sets a property a project reads | **0** | **1**: not read |
| a `paket.dependencies` and a `paket.lock` | **0** | **1**: Paket's, which this check does not read |
| a `.csproj` that does not parse | **0** | **1**: not read |

A project with a `packages.lock.json` that holds its references, or with no package references, is
unchanged unless something in the lockfile has a high or critical CVE. One whose references have none
passes with an advisory, until it has a lockfile. A [snapshot](configuration.md#known-findings) can
hold each finding.

A project that already had another manifest was scanned by osv-scanner, which reads project files
and lockfiles but not central package management, and its NuGet findings blocked only where the
project had some lockfile. A package this scan judges at a version is now this scan's. What it does not
read (a `.deps.json`, an SBOM) is judged as before.

### In v1.21.0

**In v1.21.0: a CVE in a requirement pinned with `==` blocks without a lockfile.** With no lockfile
in the project, every high or critical finding in a `requirements.txt` was an advisory, on the grounds
that osv-scanner resolves what the requirements require to versions no install produces. That is true
of what the pins require, not of the pins: pip installs exactly the version `==` names, so a
requirements file holding `pg8000==1.31.2`, with two high advisories fixed in 1.31.5, passed. A
finding in a package some requirements file pins at the version it is in now blocks, and a
[snapshot](configuration.md#known-findings) can hold it; the rest stay in the advisory, which names
them. Can turn a passing run red.

| `requirements.txt`, no lockfile | v1.20.0 | now |
|---|---|---|
| `pg8000==1.31.2` (high advisories) | 0, both advisory | **1** |
| `pkg[extra]==1.2.3; python_version >= "3.10"`, or `===1.2.3` | 0 | **1** on its findings |
| `sphinx==4.0.0`, a finding in sphinx and one in what it requires | 0 | **1** on sphinx's; the other an advisory |
| `pkg==1.2.*`, or `pkg>=1.2` | blocks as a file that does not pin | the same |

A pin in a file osv-scanner does not read (`requirements/dev.txt`, a link, `jinja2 (==2.4.1)`) was an
advisory too, and blocks the same way now.

**In v1.21.0: a CVE in a module a `go.mod` requires blocks without a `go.sum`.** A `go.mod` was read
like a manifest of ranges, so with no `go.sum` in the project its findings were an advisory: a `go.mod`
requiring `golang.org/x/text v0.3.0`, which has high advisories, passed when the project had no Go files
for the build check to build. From `go 1.17` on, a `go.mod` lists every module the build needs, indirect
ones marked, at the version that builds, so a finding at a version one requires (or a `replace` names)
blocks now, as a `go.sum`'s does. Can turn a passing run red.

| `go.mod`, no `go.sum` | v1.20.0 | now |
|---|---|---|
| `go 1.17` or later, a finding in a required module, direct or `// indirect` | advisory | **blocks** |
| `go 1.16` or earlier, or no `go` line | advisory | advisory |
| a finding in the standard library, at the `go` line's version | advisory | advisory |

Each `go.mod`, a nested module's included, is judged on its own `go` line and for its own requires.
A missing `go.sum` is not itself a finding.

**In v1.21.0: Go is built on the Go its go.mod asks for, and the build writes nothing into the
project.** `build_check` built every Go project in `golang:1.22`, whose toolchain does not upgrade
itself, so a `go.mod` asking for a newer Go blocked as build errors: `go.mod requires go >= 1.27.1
(running go 1.22.12)`. Go 1.22 reached end of life in February 2025. The image is now the newest Go
release line for a `go` line that asks for it or an older one, and exactly the version a newer `go`
line names. Can turn a blocking run green.

| The root `go.mod` says | v1.20.0 | now |
|---|---|---|
| `go 1.22` or older | `golang:1.22` | `golang:1.27`, the newest line |
| `go 1.27.1` | **blocks**: requires go >= 1.27.1 | `golang:1.27.1` |
| `go 1.28rc1`, or anything not a release number | `golang:1.22`, then blocks | **could not run**, exit 3 |
| a Go with no image yet | `golang:1.22`, then blocks | **could not run**, exit 3 |

The project was also mounted read-write, and the build ran `go mod tidy` and `go build ./...` in it:
on a `go` line the image could build, a module the code imported and `go.mod` did not require was
written into `go.mod`, a `go.sum` was written, and a lone main package's binary was left in the
project. The gate was editing the project it judged, and then blocked on its own edit: in a project
with a module in a subdirectory, `go mod tidy` rewrote the root `go.mod`, and the run failed as
uncommitted work it had written itself. It is mounted read-only and built in a copy now.

**In v1.21.0: an advisory with no severity score blocks where a high one would.** The controls move
to dep-audit v1.2.0. Up to v1.1.0, dep-audit left an advisory with no CVSS score out of its findings
at every threshold, and the Go vulnerability database scores none of its own: of the 25 advisories
osv-scanner reports for `golang.org/x/net v0.20.0`, 17 have no score, and dep-audit returned none of
them. It returns them now, marked, and the gate judges each where it would judge a high finding: it
blocks behind a lockfile, a `go.sum`, a `==` pin or a `go.mod` of `go 1.17` or later, is an advisory
where a high one would be, and a [snapshot](configuration.md#known-findings) can hold it. It is not
called high: each is listed with `(no severity score)`, and a count counts the two kinds apart, as in
`17 finding(s) with no severity score (treated as blocking)` and `2 finding(s) (1 at or above high
severity, 1 with no severity score; treated as blocking)`. **Can turn a passing run red, Go projects
most of all.**

On the calibration projects no verdict moved: each of the twelve that gained findings already blocked on
scored ones, and the four controls and wolfproof gained none. ktor-samples and spring-petclinic are not counted: osv-scanner stops on both (exit 127)
under either dep-audit version.

| Project | Findings with no score, now blocking |
|---|---|
| bitwarden | 10 |
| pygoat | 8 |
| gitea | 6 (Go) |
| netbox, redash | 4 each |
| juice-shop | 3 (`package.json` with no lockfile) |
| dvcsharp-api | 2 (NuGet) |
| node-express-realworld-example-app, vue-realworld-example-app | 2 each |
| outline, railsgoat | 1 each |
| kotlin-spring-realworld | none; 1 more advisory, as it has no lockfile |

**In v1.21.0: a project with a `go.work` builds.** `build_check` ran `go build ./...` with
`GOFLAGS=-mod=mod`, and the go command refuses `-mod=mod` in workspace mode, so every project with a
`go.work` at its root blocked as build errors: `-mod may only be set to readonly or vendor when in
workspace mode`. With a `go.work`, each module it uses is now built, with no `-mod` flag; without one,
the build is as it was. Can turn a blocking run green.

| The project | v1.20.0 | now |
|---|---|---|
| a `go.work` using two modules, one importing the other | **blocks**: `-mod may only be set …` | builds |
| the same, with no `go.sum` in either module | **blocks** | builds |
| a `go.work` the go command rejects | **blocks** | **blocks**, with go's own error |
| no `go.work` | as before | as before |

**In v1.21.0: a Go module that is one main package builds beside a directory of its own name.**
With no `-o`, `go build` writes a binary when what it builds is one main package, named after the last
element of its import path, and fails when a directory of that name is where it would go: `go: build
output "app" already exists and is a directory`. It fails before it compiles anything, so a project
that builds blocked as build errors, and a project with a compile error was reported with this line in
place of it. The build now writes to `-o /dev/null`. Can turn a blocking run green.

| The project | v1.20.0 | now |
|---|---|---|
| module `example.com/app`, `main.go` at the root, an `app/` directory | **blocks**: `build output "app" already exists` | builds |
| a `go.work` with `use ./a`, module `example.com/a`, one main package | **blocks** (`-mod may only be set …`) | builds |
| the first, with a compile error | **blocks**, naming the directory | **blocks**, naming the compile error |

### In v1.21.1

**In v1.21.1: a batch Semgrep does not finish no longer costs the whole injection scan.** The
injection check gives Semgrep the files 400 at a time and stops a call at 5 minutes. One stopped call
made the whole check could-not-run, `semgrep did not finish within 300s; nothing was checked for
injection`, and the findings of every batch that had finished were dropped. Now a stopped batch is
split in half and tried again, down to 25 files, and the batches after it in that pass are no larger
than its halves, so a busy machine pays for one timeout and not one a batch. Files that still do not
finish are named, beside what the rest of the scan found, and the run still exits 3. The calls that time out and the retries after
them share 15 minutes; once that is spent nothing more is run, and the files not yet scanned are named
too. A file the first pass did not scan is not scanned for calls to project helpers either, and the
helpers it defines are not followed; the line says so. A call stopped by a signal from outside the
gate, such as the out-of-memory killer, is split and retried the same way, and a file still stopped on
its own is named with the signal, not as slow. A helper pass that cannot run at all is one more
could-not-run line, and the first pass's findings and the files it left out are still reported.

| The project | v1.21.0 | now |
|---|---|---|
| a batch that does not finish in 5 minutes, whose halves do | **exit 3**, nothing checked | judged on every file |
| a file that does not finish even in a batch of 25 | **exit 3**, nothing checked, no findings | **exit 3**, the file named, the other files' findings reported |

A project that was could-not-run can now block, on findings the rest of the scan was never allowed to
report. See [troubleshooting](troubleshooting.md) for what to do about a named file.

**In v1.21.1: the first pass is minutes faster on minified JavaScript.** The rules that find the
project's helpers which inject (candidate rule #22) took every use of a parameter's name inside a
function as a source. They now take the parameter where the definition declares it, and the taint
flows from there. On a minified bundle, whose nested functions all call their parameters `e`, `t` and
`n`, the old rules took minutes, and Semgrep's own per-rule `--timeout` did not stop them: of the 364 s
the summary rules took on flaskbb, its `static/app.js` took 353 s; the shipped rules take 7.5 s on that
file. Measured on 34 projects against
v1.21.0, by rule and place:

- flaskbb was could-not-run at the 5-minute limit on v1.21.0. It now finishes in 145 s, and reports 3
  blocking findings and 15 advisories.
- CTFd, with dozens of minified theme bundles, took 344 s, and now 168 s.
- On the other 32, no finding appeared or went away.
- Timed one after the other on a quiet machine, none of the 11 projects measured got slower: Bitwarden
  1,392 s to 1,358 s, Gitea 852 s to 845 s, and Juice Shop and WebGoat about a fifth faster.

One finding can go: a helper that overwrites its parameter before the sink (`cmd = "ls"` and then
`os.system(cmd)`) was summarised as one that injects it, and a call to it with request data blocked. It
no longer does. None of the 34 projects had one.

### In v1.22.0

**In v1.22.0: test suites and Go modules below the root are found and run there.** The `tests`
check looked for `go.mod`, `pom.xml`, `build.gradle`, `package.json`, `Cargo.toml`, `composer.json`
and `Gemfile` only at the root, so a project that keeps its services in directories of their own was
exit 3 on every run: "the tests are Go and there is no go.mod", "there is no pom.xml or build.gradle".
Each suite now runs in the directory of the build file above its tests (the nearest `go.mod`; the
outermost build file for Maven, Gradle, Cargo, Composer and Bundler; for JavaScript the outermost
`package.json` that declares a runner), named with its directory. A Go module nested in the root module
is a suite of its own, where `./...` at the root never reached it. The `build_check` Go build did the
same: with no `go.mod` or `go.work` at the root it ran `go build ./...` there and failed, "directory
prefix . does not contain main module", which blocked as build errors. Each module below the root is now
built in its own directory, and Go files in no module are named as not built. Neither reads Go under
`testdata/`, `vendor/`, or a directory whose name starts with `.` or `_`, which the go command skips.

| The project | v1.21.1 | now |
|---|---|---|
| Go tests in `services/community`, with its `go.mod` there | **exit 3**, "there is no go.mod" | `go test in services/community` runs |
| Go code in modules below a root with none | **exit 1**, build errors | each module built |
| a `package.json` declaring vitest in a subdirectory of a Go project | **exit 3**, "there is no package.json" | `vitest in agent-runner` runs; not installed there, it blocks, as at the root |
| karma specs in a subdirectory | **exit 3**, "there is no package.json" | **exit 3**, the suite named as one that runs in a browser |

A project that was exit 3 can now block, on a suite that runs and fails. Two more lines can appear: a
Gradle build that fails in Gradle itself before any test (a plugin or class that would not load) under
a major version other than the wrapper's is exit 3 and names both versions, where at the root it blocked
as tests that failed, while a compile error in the project's code still blocks; and a `package.json` declaring
karma says so, where it said the `package.json` declares no runner.

The time limit (`WOLFPROOF_TEST_TIMEOUT`, 120 seconds by default) is per suite, and the suites run one
after another, so the longest a `tests` check can take grows with the number of suites: a project with
twelve Gradle builds below the root, as ktor-samples has, can take up to 24 minutes where it took at
most two. Set the limit lower, or give CI's job a timeout of its own, if that is too long.

**In v1.22.0: a Jinja or Django template named `.js` is no longer a syntax error.** `build_check`
ran `node --check` on every `.js` file, and a template's `{% … %}` tags fail it. pyload's themes keep
ten such files under `templates/js/`, and the project blocked on them on every commit; the only way
past was a fixture marker, which takes the directory out of every check. A file under a `templates/`
directory that `node --check` fails at a template statement tag is now named in an advisory as not
syntax-checked, and does not block; one that fails anywhere else is still a syntax error. On pyload the ten are named and its other nine `.js` files are
checked and pass.

**In v1.22.0: the pre-commit hook lets through, with a warning, a commit that part of the gate
this machine lacks could not check.** Under `--pre-commit`, which only the hook passes, a run where
the only parts that could not run are ones this machine does not have (a scanner, toolchain or test
runner not installed; the list is in [configuration.md](configuration.md#the-pre-commit-hook)) and
nothing that ran blocks exits 0 and prints a `WARNING`, where it exited 3 and blocked the commit. **Local commits can now carry work those checks never judged.** CI is unchanged
and catches it: the Action, the stanza's command and factory mode exit 3 on the same tree. The JSON
report's verdict does not move: `exitCode` stays 3, with `incomplete: true` and its could-not-run
list, and the new `processExit: 0` and `localWarning: true` say what the hook's process returned.
Every report now carries `processExit`, equal to `exitCode` except in that case. Only the git hook
passes `--pre-commit`; CI must not, and where `CI` or `GITHUB_ACTIONS` is set the gate ignores the
flag for the verdict, exits 3 as CI does, and says so on stderr. The AGENTS.md stanza gains a paragraph telling the agent that a `WARNING` from
the hook is not a clean commit; `init --upgrade` writes it. Still
blocked in the hook with exit 3, as in CI: everything else that could not run (a file too large to
read, a scan that timed out, a suite that did not finish, a check that crashed, a control the
project's configuration names that did not run or answered with anything the gate could not use), a blocking finding, a configuration the gate could not read, and a
gate that failed or is not installed. `--pre-commit --factory` is now a usage error. No hook needs replacing:
the gate decides, and `init --upgrade` only refreshes the hook's comment.

**In v1.22.0: a blocking finding says how to fix it in the project's own language and
framework.** Text only: no verdict, count or exit code moves. A SQL injection, command injection,
path traversal or SSRF finding ends with the safe form in each language it was found in, taken from
the rules' own samples; an SSRF form adds that the value in the path is checked against an
allow-list. A dependency finding ends with the version that fixes each package, and a
secret finding with each credential's file and line and secret-guard's remedy: both were cut off
before, where the control's answer ran past 1,200 characters. The authentication finding names the
form for Gin, Echo, chi or gorilla/mux, or plain `net/http`, where it named Go middleware in
general, and says the check in a handler verifies the credential; for Java it names the
`SecurityFilterChain` rule that covers the route; for Express it says app-wide middleware goes
before the routes and routers it covers; and for Flask it says a check at the top of the view
confirms the caller is signed in or their credential verifies. A reader matching the old wording of
those four lines will need to change.

**In v1.22.0: `init` writes what the gate blocks on into the AGENTS.md stanza.** A section,
"What the gate blocks on here", ends the stanza: authentication, injection, credentials and
dependencies, each with the forms it accepts in the languages and frameworks `init` finds in the
project, the same forms the findings name. A project with no source yet gets the rules without
forms. `init --upgrade` writes it into an existing stanza, and writes it again after a language is
added. A copy of the template used elsewhere has a new `{{RULES}}` placeholder to fill or remove.

**In v1.22.0: a symbolic link no longer stops the injection check.** The gate gives Semgrep each
file by name, and Semgrep refuses a target that is itself a symbolic link ("Invalid scanning root …
is a symbolic link"). One such file failed the whole call, so a project with a single symlinked
source file was exit 3, "nothing was checked for injection", with no finding from any file. A file
deleted while the gate ran did the same. Now a link to a file in the project, named as code, is
scanned as that file, once, and a finding is reported there. A link into `node_modules`, `vendor` or a
declared fixture counts the same way, so the linked file can block. A link to a file outside the
project, or to one not named as code, is named on its own line as not checked, and the run still
exits 3 on it alone. A file Semgrep refuses for any other reason is named the same way, and the rest
of the project is scanned. A symbolic link to a directory is still not walked.

| The project | v1.21.1 | now |
|---|---|---|
| `link.py -> app.py` beside `app.py` | **exit 3**, nothing checked for injection | `app.py` scanned once; its findings block |
| `lib.py -> node_modules/x/lib.py` | **exit 3** | the linked file is scanned and reported at `node_modules/x/lib.py` |
| `shared.py -> /elsewhere/shared.py` | **exit 3**, nothing checked | **exit 3**, `shared.py` named; the rest scanned and reported |
| `public/sw.js -> packs/sw.js`, with `packs/` not built (mastodon) | skipped | skipped |

A project that was exit 3 here can now pass, or block on what the scan finds.

### In v1.22.1

**In v1.22.1: a Terraform root whose `terraform init` this machine could not run is exit 3,
naming the host and the fix.** A configuration whose modules or providers come from a private
registry or mirror (an internal Artifactory, say) cannot be initialised on a machine with no token
for that host. terraform-guard v1.2.0 left an empty `.terraform` behind, skipped init on the next
call, and reported validate's "Module not installed" or "there is no package for … cached in
.terraform/providers"; the gate printed that as a finding, one per root, and it read as a schema
error in the project's own files. The pin moves to terraform-guard v1.3.0, which reports a failed
init as init's failure: what could not be fetched, from which host, and whether the cause is this
machine's (a credential, an untrusted certificate, no route) or the configuration's. The gate reads
it:

| `terraform init` failed because | v1.22.0 | now |
|---|---|---|
| the host wants a token (401, 403, "requires authentication credentials", a `git::` source asking for a username) | **exit 1**, validate's error as a finding, per root | **exit 3**, one line per host naming every root behind it and `TF_TOKEN_<host>` or a `credentials` block to set |
| this machine does not trust the host's certificate | **exit 1**, as above | **exit 3**, naming the host and the trust store |
| the host cannot be reached | **exit 1**, as above | **exit 3**, naming the host |
| the version asked for does not exist | **exit 1** | **exit 1**, init's own error |
| a reason terraform-guard does not name | **exit 1** | **exit 1** |

What terraform-guard's source scan finds in the same root is still reported, as it needs no init.
The line is not one the local pre-commit hook warns past: the project chooses its module sources, and
one pointed at a host nobody can reach would otherwise pass the hook. Run where the host is reachable
with the token set, or in CI with it set as a secret. Proxy and CA variables (`HTTPS_PROXY`,
`NO_PROXY`, `SSL_CERT_FILE` and their kin) and `SSH_AUTH_SOCK` now reach `terraform`, so a machine
that reaches its registry through a proxy can initialise from the gate as it does from a shell.

### In v1.23.0

**In v1.23.0: `.use(...)` authentication middleware counts for the routes registered after it.**
In JavaScript and TypeScript, a route counts as protected by `app.use(requireAuth)`, `router.use(...)`
or a path-scoped `app.use('/api', requireAuth)` only when the middleware is registered before the
route, on the route's object or on every object its router is mounted on, as Express, Koa and Hono
run it. The finding's note says where: "authentication middleware registered before it
(server.js:12)". [What it checks](checks.md) lists what is followed (mounts across files,
`require('./routes')(app)`, koa-mount, Hono's `app.route`, the order in which the app's file loads
others) and what is not (a router mounted from a computed path gets no credit), and which names count
as authentication middleware: one that says it checks a request and nothing else (`requireAuth`,
`authMiddleware`, `jwtAuth`, `authenticateToken`, `verifyToken`), not a rate limiter for the sign-in
routes (`authLimiter`), a function that reads who is signed in (`attachAuthUser`), a member that sets
it up (`auth.initialize()`, `auth.session()`), a session or token named for authentication
(`authSession`, `authToken`), or a member of an object that gathers routers (`routes.auth`). A name
imported or destructured first in a `.use` of two or more arguments (`app.use(admin, requireAuth)`)
is a path that cannot be read, unless it is middleware. A NestJS route counts for an authentication
`app.use(...)` with no path on the app `NestFactory.create(...)` makes, on every such app where there
are more than one (not counting an app made in a test file such as `test/app.e2e-spec.ts`), registered before that app's first `listen(...)` or `init(...)`; a Fastify route,
or one in a file that imports Fastify or NestJS alongside express, for one with no path on its own
instance, registered before it. A route served without a framework is not credited by `.use`.

A project whose routes are declared or mounted before its authentication middleware can now block.
Against v1.22.1, 275 of the 3,724 routes on the calibration projects go from protected to open, all
in the five projects below, and none from open to protected. Each of the five has one more blocking
finding. Four of them were already blocked, so one verdict moves, hono-examples, to blocked:

| Project | Now open | Why |
|---|---|---|
| hono-examples | 37 | only `/auth/*` is behind `basicAuth` |
| juice-shop | 183 | 4 upload routes in `server.ts` declared before its first authentication `.use`; 97 in `data/static/codefixes/`, snippets of `server.ts`; 82 whose only `.use` before them is `verify.jwtChallenges()` or `security.updateAuthenticatedUsers()`, which watch for solved challenges and record who is signed in, and call `next()` for every request |
| mcp-sdk | 29 | example servers' routes with no authentication middleware (the branches without OAuth), and the OAuth `authorize` and metadata handlers |
| outline | 23 | public pages (`/s/:shareId`, `/static`, `/locales`, embeds, sitemap, robots), `/_health`, 405 and 404 answers, OAuth `/revoke`, a client call read as a route, and one `PUT` whose middleware is on its fifth line |
| mastodon | 3 | the streaming health route, registered on the app while the authentication is on the API router, and two mock-service-worker handlers in `app/javascript/testing/` |

**In v1.23.0: a JavaScript route or `.use(...)` written in a string is not read.** A route-shaped
call in a string or a template's text, such as `'Paths.get("/srv/uploads", name)'` in a table of
examples, is not a route, and a `.use(...)`, a setup call or a NestJS app there registers nothing.
A template's `${...}` is still code. A comment or a regular expression in a route's or a `.use`'s
arguments is stepped over, so a quote in one opens nothing and a route's middleware is read to the end
of its own call. No calibration route moves; this repository's own fix-hint table held the one route
it took away.

**In v1.23.0: a JavaScript comment is not read as code wherever it starts on its line.** A comment
after code, or a block comment opened after code, is blanked as a comment that starts its line is: a
`.use(...)` or a route there registers nothing, and a word there is not a route's middleware. One
calibration route moves, in Express's own tests: `GET /account/edit` read as protected by the word
"authenticated" in `// faux authenticated user`, and is now open.

**In v1.23.0: a could-not-run line about this machine says so, and what to install.** A line
about a part of the gate this machine lacks (Docker for the Go build, Semgrep, gitleaks, a test
runner, and the others the pre-commit hook warns past) is followed by "on this machine, not in the
project", what to install where the line does not already say, and "Do not change the project to
get past this line." The note is in `couldNotRunAdvice` in the JSON, which the Action prints too, so
CI says what the CLI says. The `AGENTS.md` section `wolfproof init` writes gains a paragraph telling
an agent to tell the user what to install and leave the code alone. Run `wolfproof init --upgrade`
to get it. Two lines also say what to do. Go files in no module name the change to make. A pull of
the Go image that failed because Docker's daemon is not running says to start it. Nothing that
blocks, counts or exits changes.

**In v1.23.0: the run ends with a summary table, one row per check.** Each row says what the
check came to (blocking, could not run, clean, or not applicable) and how many lines of each kind it
wrote above; the checks that wrote nothing share one row. The same rows are `summary` in the JSON,
and the Action prints the table in the log and writes it to the job's summary page. The `AGENTS.md`
section `wolfproof init` writes now asks an agent to report the result as one table with a row per
blocking finding and per line that could not run, with its own reading of each (real, likely false
positive, or unsure, quoting the code), and to name `wolfproof review` or the opt-out comment as the
way to record a false positive rather than changing the code. Run `wolfproof init --upgrade` to get
it. Every line the table counts is still printed above it, and nothing that blocks, counts or exits
changes.

**In v1.23.0: the secret scan names every credential it found, one blocking line per file.**
Before, every credential was one blocking line holding the first 1,200 characters of secret-guard's
answer and at most fifteen locations: a project with 153 credentials showed fifteen, and nothing
listed the rest. Now each file with a credential is its own line, naming each credential's line and
rule and marking the ones that matched only a heuristic rule, and the first line gives the total
and secret-guard's remedy. `BLOCKING` counts files with credentials where it counted 1, and each
credential is a `records` entry (`secret:<rule>:<file>:<line>`). What blocks and the exit code do
not change. The `AGENTS.md` section says a credential has no review and that dismissing one in
`.gitleaksignore` is the user's to do; `wolfproof init --upgrade` gets it.

**In v1.23.0: the dependency scan names every vulnerable package, one blocking line each.**
Before, the lockfile scan's findings were one blocking line holding the first 1,200 characters of
dep-audit's answer and the fixed versions of fifteen packages, and the lines for a `package.json`
with no lockfile, NuGet references and pins osv-scanner does not read named fifteen findings each.
Now each vulnerable package is its own line: every advisory against it with its score and summary,
whether the project declares it, the files it was found in, and the versions that fix it. A package
in several lockfiles or manifests is one line, and an advisory against it is listed and counted once,
where a package in two lockfiles was counted twice. The first line gives the total and the scan's
advice. `BLOCKING` counts vulnerable packages
where it counted one line per scan; each finding was already a `records` entry. What blocks and
the exit code do not change.

**In v1.23.0: the Go build pulls its image only when this machine does not have it.** It
pulled on every run, and a pull asks the registry even for an image already here. On Docker Desktop
that goes through the credential helper, which can wait on a dialog nobody sees, so every Go build
sat out `WOLFPROOF_DOCKER_TIMEOUT_MS` and could not run, with the image on the machine. Now the
gate asks Docker for the image first (`docker image inspect`) and pulls only when it is missing. A
tag such as `golang:1.27` stays at the patch release first pulled until you `docker pull` it again;
a CI runner starts with no images, so in CI nothing changes. A Docker that stops answering when
asked for the image is could-not-run, "…while looking for golang:… on this machine". What blocks,
counts or exits does not change.

**In v1.23.0: a constant in capitals first in a `.use(...)` is middleware when it is authentication
middleware.** In JavaScript and TypeScript, `app.use(JWT_AUTH, router)` and `app.use(AUTH_GUARD,
router)`, where the constant is made by authentication middleware, imported from a package under a
name of more than one word, or a function another file exports, count for the router's routes as
`app.use(jwtAuth, router)` does. A name written like a path's is middleware when it is a router or a
function another file exports, of any case (`adminRoute`). A path constant (`API_PREFIX`,
`AUTH_PATH`), one word in capitals (`AUTH`, `JWT`) and a constant made by other middleware are still
read as paths. No calibration route moves.

### In v1.23.1

**In v1.23.1: Java routes take their class's path, and each Spring Security filter chain is read
on its own.** A class-level `@RequestMapping` was reported as a route of its own, and the routes in
the class were reported without its path, so a security rule for `/identity/api/v2/**` never matched
them. A mapping written with `path =`, or with no path, was not read at all. And a configuration
whose `.authenticated()` came more than 400 characters after `authorizeHttpRequests` protected
nothing, so every route was reported open. Now each route's full path is matched against the rules of
every filter chain, in order, and a route counts as protected when every chain that can take it
requires authentication for it.

| The project (calibration) | v1.23.0 | now |
|---|---|---|
| WebGoat: two applications, each with a chain requiring authentication after a permitted list | 193 routes, 189 open | 254 routes, 12 open: the 7 paths the two configurations permit, and 5 service mappings whose paths are constants, under a chain that permits paths before it requires authentication |
| spring-realworld: `@RequestMapping(path = ...)` and `@GetMapping` with no path | 0 routes | 19 routes, 7 open: the reads, sign-up and sign-in it permits; **blocked**, as its Kotlin port is |
| spring-petclinic: `@RequestMapping("/owners/{ownerId}")` on the class | 18 routes | 17: the class mapping is not a route |

A chain's rules include those of a method or field of its class that it names
(`authorizeHttpRequests(this::authorize)`, a `Customizer` field). A chain with no authorization rules
(`httpBasic` or `formLogin` alone) checks no access, so a catch-all chain of that kind now opens the
routes it can take, where any `.authenticated()` elsewhere in the project protected them.

A project that passed because no route was read, as spring-realworld did, can now block on the routes
its configuration permits. A project whose configuration was more than 400 characters long can now
pass.

In Java and Kotlin, a path rule whose paths are not string literals
(`requestMatchers(PUBLIC_PATHS).permitAll()`, `authorize(PUBLIC_PATHS, permitAll)`) may match any
route that reaches it, so a permit of that kind opens every route the rules before it do not decide,
where it was skipped. A path, the class's or the method's, that is not string literals
(`@RequestMapping(BASE_PATH)`, `@GetMapping(API + "/users")`) or holds a property placeholder
(`"${api.prefix}/users"`) is reported with that expression for the path (`/<BASE_PATH>/{id}`), where
the route was reported by its literal part, without its class's path, or not at all; a filter chain
protects it only where it requires authentication before it permits any path. A mapping that names
several paths (`@GetMapping({"/a", "/public/a"})`), or sits in a class that does, is a route for each,
where only the first path was read. A mapping on an annotation type (`@GetMapping("/x") public
@interface XGet {}`) is no longer reported as a route. Either can move a project from passing
to blocked. No calibration route moves.

### In v1.23.2

**In v1.23.2: a JavaScript route's middleware is read from what its call names, not from its
inline handler's body.** An inline function among a route's arguments (`(req, res) => {...}`,
`async function (req, res) {...}`, an arrow with an expression body, one passed through
`asyncHandler(...)`) was read as route middleware for its first lines, so a handler that checks no
one counted as protected when an error string, a log line or a local there said `unauthorized`,
`currentUser`, `bearer` or `jwt`. That body is now judged by the
[rule for checks inside the handler](checks.md#authentication-checked-inside-the-handler), in
Express-shaped route calls, chained `.route(path).verb(...)` calls and Fastify's `route({...})`
object. The value of a Fastify `preHandler`, `onRequest` or `preValidation` option is still read as
the route's hook. A middleware written in place counts when the handler rule reads its check
(`if (!req.isAuthenticated()) return res.sendStatus(401)`); one written as a conditional expression
(`req.isAuthenticated() ? next() : res.sendStatus(401)`) does not, and its route is reported open. A
handler that reads a credential header by a constant its own file declares
(`req.get(API_KEY_HEADER)`, with `const API_KEY_HEADER = "x-api-key"`) counts when it refuses with a
401 or 403 in an `if` whose condition uses the value read. This can move a project from passing to blocked. In calibration, 4 routes
move to open and no verdict moves. In the MCP TypeScript SDK (29 to 31 open), OAuth dynamic client
registration accepts anyone, as the protocol has it, and was credited for the
words `client_secret` and `token_endpoint_auth_method` in its handler; an example form checks its
session cookie through a helper the handler rule does not follow. In OWASP Juice Shop (183 to 185),
`GET` and `POST /dataerasure` look the caller up in the shop's own token store, which the handler
rule does not read. The other 46 projects do not move.

**In v1.23.2: a requirement is covered by the injection check only for what the injection rules
block on, as the README lists it.** A task or baseline sentence that named a class the rules block
on beside anything else was listed as covered by `sast` unless the second was one of the few classes
it knew to be uncovered: open redirect, prototype pollution, mass assignment, regex injection or
ReDoS, unsafe reflection, any other injection, or a weakness of another kind ("prevent SQL injection
and open redirects", "prevent SQL injection and race conditions"). Now nothing else in the sentence
may ask for more: besides the classes the rules block on, it may hold only the subject and verb
before them, a scope whose head is a place in code or data ("in the login form"), a means that is
itself covered or data ("with prepared statements"), and the verb after them ("are prevented"). A
sentence that gives its classes by example ("injection such as SQL injection"), hedges them ("at a
minimum"), quantifies over injection in general ("all injection attacks") or leaves them open
("etc.") is not covered either. Such a sentence is unread, as one
naming LDAP or template injection was, and its note says what `sast` does not check for, or which
words are none of its classes. Deserialization and reflection in general are uncovered; a loader or
call the code-injection rules read, named on its own (`pickle.loads`, `yaml.load`, Ruby's
`Marshal.load`, `unserialize`, `constantize`, `const_get`, `public_send`, `Type.GetType`,
`call_user_func`), is covered. A sentence that names no class the rules block on gets no note
about them. A sentence about XML external entities is noted as getting an advisory, not a block. This
changes only what the run says about the task text: no check switches on or off, and no verdict
moves. None of the task files in this repository is read differently.

### In v1.23.3

**In v1.23.3: a JavaScript route's middleware is read in the order its arguments run, and not
from strings or regular expressions.** A name that reads as authentication counted wherever it stood among a route's
arguments. Two places it counted are ones where it protects nothing. After an inline handler that
cannot pass the request on, `app.delete('/users/:id', async (req, res) => {...}, requireAuth)`, the
middleware never runs; the same held for a check written in a function after the handler, and for a
handler passed through a wrapper such as `asyncHandler(...)`, and for an Express handler that
hands the request to a controller, `(req, res) => controller.remove(req, res)`. And in a string or a regular
expression, such as another middleware's option (`cors({ origin: 'requireAuth' })`), a header a
validator names (`header('authorization')`) or the path of a Fastify
`route({ url: '/auth/reset', ... })`, the word names no middleware. Such a route was reported protected and is now reported open. A middleware
written before the handler, or after a function that calls `next`, counts as before, as does one
whose own arguments are strings (`passport.authenticate('jwt')`, `auth('admin')`). Measured on the
calibration projects and this project's controls: no route is read differently, and no finding or
verdict moves.

**In v1.23.3: every method of an Express chained route is read.** In
`router.route(path).get(...).post(...)`, the chain was read to its first `;` before a `)`, so a
handler written `req => { ...; }`, or a `;` in a string among the arguments, ended it: the route was
neither checked nor listed as unread, and any method after it was dropped. A chain with `.head` or
`.options` among its methods stopped there the same way. Each method's call is now read to its own
closing parenthesis. Measured on the calibration projects: express reads 255 routes, not 251, the
four new ones open and all in its tests; juice-shop reads 265, not 250, and 200 are open, not 185:
twelve are in its `codefixes` snippets, and three in `server.ts` are the `put` and `delete` of
`app.route('/api/Users/:id')` and the `delete` of `app.route('/api/Hints/:id')`, read as the same
calls written `app.delete(path, security.denyAll())` already are. A project with such a route can
see one more endpoint, open or protected as its call says.

**In v1.23.3: a header is a credential header by the words of its name.** A handler that read a
header and refused without it counted as checking a credential when the header's name held `key`,
`token`, `secret` or `auth` anywhere, so `x-author`, `x-monkey`, `x-keyboard-layout`, `x-tokenizer`
and `x-secretary` each counted. That held for a JavaScript header named in place or by a constant,
Go's `r.Header.Get(...)`, and a FastAPI `Header()` parameter, and a property such as
`req.headers.authorizationHint` counted as `req.headers.authorization` does. A header now counts when one of the
words of its name is a credential word, alone or run together after a word such as `api`
(`x-api-key`, `XApiKey`, `x-apikey`, `x-access-token`, `x-oauthtoken`), so a route credited only
by such a name is now reported open. A name whose credential word is run into a word that is not
such a prefix no longer counts, nor does a name in capitals with nothing to split it at: in
JavaScript `req.get('x-licensekey')` and in Go `r.Header.Get("XAPIKEY")` name no credential, where
`x-api-key` and `X-API-KEY` do; and a FastAPI parameter such as `xapikey` no longer counts, where
`x_api_key` and `api_key` do. A CSRF token's header no longer counts in any spelling
(`x-csrf-token`, `X-CSRFToken`, `x-xsrftoken`, a FastAPI `csrf_token`): it proves the request came
from the site's own page, not who sent it, so a route whose only check was one is now reported open.
Measured on the calibration projects and this project's controls: no route is read differently, and
no finding or verdict moves.

**In v1.23.3: a Go route's middleware is read from its own registration call.** It was read
from the three lines or 240 characters after the call, so a route took middleware from whatever
followed: a handler declared on the next line that answered 401, the next route's middleware, or a
comment. A route is now read as far as its call's closing parenthesis, over as many lines as the
call takes, with comments, the contents of strings and the body of a `func` literal handler left
out, so an auth word in a string argument (`withLog("requireAuth", h)`) no longer counts. On the
calibration projects only gitea moves: 706 to 741 of 823 routes open, still blocked as before. Of
the 35, 18 were credited by a neighbouring route's middleware, and 17 by the middleware written
after the end of the group they close, which this check does not read as theirs. A `func` literal
handler or middleware is judged by what its body does, and the Go check now reads gin's forms there
as it reads net/http's: a credential header read with `c.GetHeader(...)`, refused with
`c.AbortWithStatus(401)`, `AbortWithStatusJSON`, `AbortWithError`, or a 401 or 403 written with
`c.JSON`, `c.String` or `c.Status` and `c.Abort()` in the same block. A literal with such a check
counts as a credential checked in the handler; one without stays open. A Go handler's refusal is
now read as code, so a status named only in a string or a comment, such as
`log.Print(r.Header.Get("Authorization"), "http.StatusUnauthorized")`, no longer counts as a
check, and a header read or a signature check only in a trailing comment
(`if !isAdmin(r) { // was: r.Header.Get("Authorization")`) no longer counts either. No calibration
route reads differently for any of these.

### In v1.24.0

Go route authentication is read much more closely: what a route is handed, in what order gin runs
it, and which names say a request without a signed-in caller is refused. Verdicts move both ways:
most changes report routes open that were credited, and a few credit routes that were reported open.
On the calibration projects only gitea moves: 741 to 799 of 823 routes open, still blocked as
before; over all 48, 1,908 to 1,966 of 3,846 routes are open and 31 projects are blocked before and
after. Of the 58, 40 were credited only by the name of their handler, such as `auth.SignIn`,
`admin.DeleteAuthSource` and `repo.ActivityAuthors`; 14 by a word in what the route was handed that
is not authentication, such as `crossOriginProtect`, scope constants from `auth_model` and form
types such as `forms.TwoFactorScratchAuthForm`; and 4 by `webAuth.AllowBasic`, which lets Basic
credentials through and checks nothing. No calibration project uses gin.

**In v1.24.0: a Go route's handler is not read as its middleware.** A handler whose name held an
authentication word protected its own route: `http.HandleFunc("/x", deleteAuthTokens)`, gin's
`r.GET("/x", authCallback)`. The handler argument is now left out of the route's middleware: gin's
last argument, Echo's first after the path, and for net/http, chi and gorilla/mux every name in the
handler argument that is not called on something, so `requireAuth(h)` still counts and
`withLog(newAuthCallback())`, `logging(authCallback, opts)` and `chain(requireAuth(), h)` do not, in
a gin or Echo file too. Nor does a handler a constructor makes, `http.Handle("/x",
newAuthHandler(db))`, or a method of a call's result, chi's `r.Delete("/x", authAPI(db).Delete)`.

**In v1.24.0: gin's middleware counts only where gin runs it before the handler.** Gin runs a
route's arguments in order, so middleware written after its handler, `r.DELETE("/x", remove,
AuthRequired())`, no longer counts. And gin's `r.Use(...)` counts only for the routes registered on
that router after it, and the groups made from it after it, as gin applies it; a route registered
before it, or on another router or group, is now reported open. A route in a function the router is
passed to counts when every call of it found is made after the authentication, and a helper the
router is handed to before the route counts when it applies authentication to it. A deferred `Use`
covers nothing, since it runs after the routes are registered, and nor does a `Use` inside an `if`,
a loop, a `switch` or `select` case, or a goroutine that the route is outside: such routes are now
reported open. So is a route on a router a function returns when one of its returns gives a router
without authentication, and one on a router whose `Use` is on another router of the same name,
declared again in a `{ }` block or a `func` literal, or that literal's parameter. A gin group made
with authentication, `r.Group("/api", AuthRequired())`, now counts for its routes, and so does a gin
`Use` that names authentication after other middleware in the same call, `r.Use(gin.Logger(),
AuthRequired())`; both were reported open. A group given authentication by a `Use` as it is made,
`api := r.Group("/api").Use(AuthRequired())`, still counts for the routes on `api`, and no longer
for those on `r`. A gin route covered this way names the file and line of that middleware. Echo, chi
and gorilla/mux apply a router's `Use` to every route whenever it is called, and are read as before.

**In v1.24.0: a Go `Use` and a route's own middleware are read by whole words of the name that
runs.** A Go `Use` names authentication by whole words of a name, so `r.Use(AuthorHeaders())`,
`r.Use(ListAuthors())`, `r.Use(limiter.TokenBucket())` and `r.Use(IdentityHeaders())` no longer
protect a router, in Echo, chi and gorilla/mux too, and a token or an identity counts only with a
word that checks it (`VerifyToken()`, `TokenRequired()`) and is not a CSRF or rate-limit token
(`ValidateCSRFToken()`, `CheckRateLimitToken()`). Only the middleware's own name is read, not its
arguments, so `r.Use(Logger(authLogger))` and `r.Use(Wrap(authMiddleware))` do not count. A route's
own middleware is read by the same words, so gin's `r.GET("/x", AuthorHeaders(), h)`, `r.GET("/x",
rateLimitGuard, h)` and `r.GET("/x", protectFromCSRF(), h)` are now reported open. In Echo, chi and
gorilla/mux, a `Use` that appears only in a string, `log.Print("r.Use(AuthMiddleware)")`, no longer
counts either. Names in lower case now count: `r.Use(jwtMiddleware.MiddlewareFunc())`,
`r.Use(jwtauth.Verifier(ta))`, `r.Use(authMiddleware)`. A JWT counts like a token, with a word that
checks it or `middleware`, or as `JWT`; a package named for one counts only where the chain ends in
such a name, so `r.Use(jwtLogger())`, `r.Use(RedactJWT())` and `r.Use(jwtutil.LogClaims())` are
reported open.

**In v1.24.0: a call that makes the handler is not read as middleware.** A call with arguments to
a function declared in the project, with `func` or as a variable given a `func` literal,
`http.HandleFunc("/x", authCallback(cfg))`, is read as making the handler, not as middleware, unless
one of that function's parameters is a handler; a name beginning `New` or `make` is read this way
too where it is declared, so a declared `NewAuthMiddleware(next http.Handler)` still counts. A
variable declared in a function's body, or in a `case` of a switch, is declared there only, a
parameter or a named result, `requireAuth func(Config) http.HandlerFunc`, is read by its type, and a
call to a function from outside the project whose name begins `new` or `make`,
`handlers.NewAuthHandler(db)` or `middleware.NewAuth(h)`, is read as making the handler, and so is
one whose own name neither ends in an authentication word nor holds one that checks, `middleware` or
`wrap`, whatever its package: `auth.CallbackHandler(cfg)`, `oauth.Handler(cfg)`,
`api.AuthHandler(db)` or `authCallback(cfg)`, so those routes are now reported open;
`auth.Middleware(h).ServeHTTP` now counts as `auth.Middleware(h)` does.

**In v1.24.0: a Go wrapper is read by the same words as a `Use`.** A net/http, chi or gorilla/mux
route's wrapper was credited by any name holding a word from a list (`currentUser`, `identity`,
`principal`, `guard`, `protect`, `apiKey`, `bearer`, `passport` and others), and is now read by the
same words as a `Use`. `requireUser(h)`, `ensureLoggedIn(h)` and `requireAPIKey(h)` still count, and
now in a gin or chi `Use` too, with `LoginRequired()`, `SignedInRequired()` and `RequireSignedIn()`;
not `RequiredUser()` or `loadRequiredUser()`, and not a name that turns the requirement off,
`NoLoginRequired()` or `SkipLoginRequired()`. So `SkipAPIKeyCheck(h)`, `NoAPIKeyCheck(h)`,
`BypassRequireUser(h)` and `DisableRequireUser(h)`, which were credited by the list, are now
reported open. By intent, these are now reported open, since none says that a request without a
signed-in caller is refused: `currentUser(h)`, `identity.Middleware()(h)`, `WithPrincipal(h)`,
`passport.Initialize()`, `Guard(h)`, `Protect(h)`, `csrf.Protect(key)(h)`, `APIKeyMiddleware(h)`,
`BearerMiddleware(h)`, and a bare `apiKey(h)` or `accessToken(h)`. A gin or chi `Use` of
`VerifyEmail()` or a bare `accessToken` no longer counts either.

**In v1.24.0: a name before the one that runs counts only with it, and a wrapper around a Gin or
Echo handler counts.** A Gin route's own middleware was credited by any authentication word in the
call, and a `Use` by a capitalised `Auth` anywhere in it. Now the word counts in the name that runs:
a package, value or field named for authentication counts only where the name after it checks, is
middleware or `WithConfig`, or is `New`, `Handler`, `Handle`, `HandlerFunc` or `Wrap`. So
`auth.RateLimit()` and `webAuth.AllowBasic` in a Gin route, and `s.AuthService.Logger` in a `Use`,
are reported open; in gitea, four public routes given `webAuth.AllowBasic`, `GET /{username}`, `GET
/{username}/{reponame}` and the branch RSS and Atom feeds, are reported open where they were
credited. `auth.New(cfg)`, `auth.Handler` and `auth.Middleware()` now count in a gin or chi `Use`
too. A wrapper around a Gin or Echo handler still counts, `r.GET("/x", requireAuth(handler))`,
`e.DELETE("/x", authWrap(h))`. After a name, `r.GET("/x", logger, requireAuth(handler))`, it counts
only where what it is handed is declared in the project as a gin handler; where it is not, the call
is read as middleware after the handler and the route is reported open, as is `r.DELETE("/x",
remove, AuthRequired(cfg))`, both of which were credited.

**In v1.24.0: an unclosed Go route call stops at the next route on its line.** A route call that
is never closed is read to its line's end as before, but no further than the next route's call on
that line, so `r.Delete("/x", r.Delete("/y", requireAuth(h)` credits `/y` and not `/x`.

### In v1.25.0

Rails routes are now judged; JavaScript route chains, two more Go refusals and gitea's own Go
middleware are read; a code file over 512 KB only for base64 or hex is read; and a YAML file that
holds nothing a check reads stops blocking factory mode. Verdicts can move both ways: a Rails app
that passed with the not-checked advisory can now exit 1, and a factory run whose only block was
such a YAML file can now pass. On the calibration projects five move and no verdict does: over all
48, routes go from 3,846 to 4,333 and open ones from 1,966 to 2,002, with 31 projects blocked before
and after. Rails adds 483 routes, 101 of them open, in Mastodon, RailsGoat and rubygems.org; gitea
goes from 799 to 734 of its 823 routes open; and hono-examples gains 4 routes, all protected.

**In v1.25.0: Rails routes are judged, and an open one blocks.** Rails routes were reported as not
checked, one line per routes file. Now each route in `config/routes.rb`, and the files it draws, is
followed to its controller's action and judged by the `before_action` callbacks that run for it,
through the class chain, concerns, `only:`/`except:` and `skip_before_action` (the full list is in
`docs/checks.md`). A route nothing protects is reported open, so **a Rails app that passed with the
not-checked advisory can now exit 1**, with each open route named with its `controller#action`. What
the project's code does not decide (a library's controller, a guard under an `if:` condition, an
action that begins with Pundit's `authorize`, a mounted engine) stays in the `auth-rails-unread`
advisory, now one entry per route with the reason, where it was one per file. So does a callback
that refuses only under a condition this check cannot prove is about the caller: a project's own
callback counts only when its refusal is guarded by a sign-in or credential check, never by its name,
and not when the check rests on a parameter, a header other than `Authorization`, or a cookie that is
not signed or encrypted. On the calibration projects: RailsGoat goes from the advisory to 19 routes,
17 open (its password-reset, sign-up and tutorial pages, and the two mobile API reads), 3 exempt, and
30 not checked, because its sign-in check also accepts an unsigned `auth_token` cookie. rubygems.org
goes to 175 routes, 61 open (the public gem API and the sign-up and password flows among them) and 43
not checked: 11 in its controller that inherits Clearance's, 8 engines and `mount_avo`, 10 pages
whose pagination check redirects on a parameter, 9 email-confirmation, WebAuthn, MFA and
dashboard steps, 3 webhook and token-exchange endpoints whose signature or token check is not one
this check reads, one that begins with `authorize`, and one under a condition. Mastodon goes from 4
routes to 293, 26 open (23 Rails routes: its public pages, `.well-known` endpoints and the instance
API; 3 in its streaming server, as before), 3 exempt with its `/health`, and 386 not checked: 198
actions that begin with `authorize`, 128 whose sign-in guard runs or is skipped only under a setting
such as `disallow_unauthenticated_api_access?`, 31 behind its redirect of anonymous callers to
permalinks, 9 ActivityPub inbox and FASP endpoints whose signature check is not one this check
reads, and 20 others. All three still block.

**In v1.25.0: a JavaScript route chained after another, each with its own path, is read, and so
is Koa's `router.del`.** A route call returns its app or router in Express, Koa and Hono, but only
the first route of `app.get('/a', h).delete('/u/:id', h2)` was read, and none of Hono's builder form,
`const app = new Hono().get('/a', h).delete('/u/:id', h2)`, which Hono's typed client needs; Koa's
`router.del(path, h)` was not read as a route. It is now, in a file that imports Koa, and in a file
that imports no framework in a project where one does when it hands a handler taking `ctx` or its
object makes another route or a `.use` there. These routes are now reported, open where nothing
covers them, so a project can find routes, and open ones, it was not told of before. A `.use`
chained among them covers the routes chained after it, on the same object, and a router made as a
chain is placed where it is mounted, as one built a call at a time is. On the calibration projects
only hono-examples moves: 38 to 42 routes, the four of its Stytch example's API, each covered by its
own `Consumer.authenticateSession...()` middleware, so 37 stay open and its verdict holds.

**In v1.25.0: two more ways a Go handler refuses are read.** `http.Error(w, msg, 401)` with the
status written as a number now refuses, as `http.StatusUnauthorized` did. And values whose braces
nest up to three deep, `gin.H{"error": gin.H{"code": 1}}`, may stand between gin's
`c.JSON(401, ...)` and its `c.Abort()`, where one pair was allowed before. A handler that reads a
credential header and refuses in one of these ways was reported open, and is now credited as a
credential checked in the handler. On the calibration projects nothing moves: gitea and the three Go
webhook deliverables use neither.

**In v1.25.0: a Go middleware named `req` and a token or a sign-in counts, as gitea writes its
own.** `reqToken()` and `reqSignIn` in a route's call, or handed to a `Use`, are read as requiring
authentication, as `requireToken()` and `requireLogin()` were; `req` counts so only in a name of two
words, since it as often names the request. `Sign` and `In` now read as one word, so
`requireSignIn()` and `SignInRequired()` count as `requireLogin()` does. On the calibration projects
only gitea moves: 799 to 734 of its 823 routes open, the 65 whose own call names `reqToken()` (55)
or `reqSignIn` (10). gitea stays blocked.

**In v1.25.0: a code file over 512 KB only for strings of base64 or hex is read.** A JavaScript,
TypeScript or Python module holding base64 in a string was skipped by every source check, and
the run exited 3, with no way out that fitted a data module. It is now read with the text of its
longest data literals replaced, on the same lines, until it is under 512 KB; injection reads the same
copy when the file is over its 1 MB. The run names the file above the verdict ("read without their
string contents"), `--json` lists it under `readWithoutLiterals`, and factory mode classes it as the
`read-without-literals` advisory, information. Only a string of base64 or hex, one run of it to a
line and at least 4 KB long, is replaced. Any other string may be code, so a webpack development bundle, whose modules are
`eval("...")` strings, stays skipped, and so does a module holding CSV, which cannot be told from
code by its characters. So a project whose only could-not-run was a base64 module can now exit 0 or
1. In factory mode only base64 or hex that decodes to an image, a font, a PDF, audio or video is
replaced, told by the bytes it starts with; a module of base64 or hex of anything else, a CSV say,
is skipped there and the run exits 3, as before, with the reason in the `source_files` entry. On the
calibration projects nothing moves: no file in them is over 512 KB only for base64 or hex.

**In v1.25.0: an ERB file that is YAML once rendered is named as an ERB template.** A Rails
`config/database.yml` with `<% if %>` on a line of its own, or `<%= { a: 1 }.to_json %>` as a
value, does not parse as YAML, and the three manifest checks named it with the parser's message
("Implicit keys need to be on a single line"). When a file does not parse and does once its ERB
tags are taken out, a key set in both branches of an `<% if %> … <% else %>` allowed, the reason
is now "an ERB template, which is not YAML until it is rendered", and the line ends with how to
render one (`erb`). The file is still not read, so nothing moves in the exit code, or in factory
mode, where it still blocks as not checked. A file whose tags parse as they stand
(`password: <%= ENV["DB_PASSWORD"] %>`) is read as before, and one that does not parse without its
tags either keeps the parser's message.

**In v1.25.0: a YAML file that holds nothing a check reads no longer blocks factory mode.** The
lines naming YAML files the manifest checks did not read now lead with two counts and sort each
file. One **may hold** what the check reads when its text names it (`kind:` and `apiVersion:`; for
the IAM check the IRSA role annotation) or one of its template tags could write it when rendered (an
output tag where a key goes, alone on its line or over several lines, a tag that does not close or
an ERB tag holding `%%>`, a value whose tag is not one of the shapes known to print one line, as
`{{ toYaml .Values.pod | nindent 4 }}`, `{{ toJson .Values.manifest }}` and `<%= File.read(path) %>`
are not, a value inside a quoted string a quote it prints would end with YAML after it (the string
runs on past the value's line, is a key or is in a flow collection), a value outside quotes in a
flow collection, a value outside quotes in a key or where a key could start after text that starts a
key the check reads, an ERB control tag that is not a condition, an `end` or an assignment, or an
assignment of anything but those shapes), or, read as YAML with its tags taken out, it has a `kind`
or `apiVersion` key (the role annotation, for the IAM check) or does not parse; it blocks in factory
mode as before, under the same ids (`k8s-yaml-unread`, `k8s-none-read`, `iam-yaml-unread`), so a
policy naming them is unchanged. One that holds none and could write none, a Rails
`config/database.yml` say, is **skipped for a valid reason**: when every unread file is one, the
line says nothing was missed and is information (`k8s-yaml-skipped`, `iam-yaml-skipped`), and with
no manifest anywhere the Kubernetes check says it found none (`k8s-none`). The manifest contract
counts only files that may hold a manifest or a container's `env:`, `envFrom:` or `containers:` (a
fragment with no `kind`, such as a Helm partial), so a variable no manifest sets is reported
missing, and blocks, when the only unread files hold none. The exit code outside factory mode does
not move. On the calibration projects, 4 files are unread, and all 4 are skipped for a valid reason
(Mastodon's `config/email.yml` and `config/sidekiq.yml`, RailsGoat's `config/database.yml`, a
juice-shop data file that does not parse). A template value inside a quoted string that runs on past
the value's line, is a key or is in a flow collection, or a value outside quotes in a flow
collection, a key or where a key could start (`kind<%= ENV["C"] %>` on a line of its own), can now
keep a file from being read as written: the file is named as not read, and may hold a manifest,
since a value that prints the quote, a comma or a colon ends the string or the entry there, or makes
the text before it a key, and what follows it becomes keys. GitHub's
`${{ }}` is text only in a file GitHub reads (under `.github/workflows/` or `.github/actions/`, or
one document whose mapping has the keys `on` and `jobs` in a `.github`, `.gitea` or `.forgejo`
directory at any depth); elsewhere it is a value like any other, in a workflow-shaped file in
`config/` too. A value that prints only a number (`Random.rand` given a literal, an ENV read's
`.to_i`, `| int`) prints none of these, so it alone makes the file skipped, not lost: Mastodon's
`config/sidekiq.yml`, with `first_in: '<%= Random.rand(5..60) %> minutes'` in a flow list, is not
read, and is skipped. Where a key could start it prints no colon, and the file is read as written,
as before.

### In v1.25.1

**In v1.25.1: a temporary directory the injection check cannot make is named, not a crash.**
The injection check writes the helper pass's rules, and copies of code files over 1 MB without
their base64 and hex literals, to temporary directories under `TMPDIR`. A directory it could not
make (`TMPDIR` a file, or not writable) used to throw out of the check: `sast` was reported as
crashed and nothing it would have found was reported. Now each is a could-not-run line that names
the directory and the error ("could not make a temporary directory under /tmp/x (ENOTDIR);
injection through project helpers was not checked."), and the rest is scanned. A rules file that
could not be written once its directory was made, or a directory that could not be resolved, is
reported the same way, and the directory removed. Semgrep writes temporary files of its own under
`TMPDIR` for some rules, JavaScript's, TypeScript's and PHP's among them: a file it could not check
for that is named in a could-not-run line with semgrep's error ("semgrep could not use a temporary
file of its own under /tmp/x (Not a directory)"), where it was named before as a file that could
not be fully parsed. A file with a syntax error is still named as not fully parsed. What no line
names was scanned, and its findings are reported. The run is incomplete, exit 3, in factory mode too.
**That is new where only semgrep's own temporary files failed:** a project with nothing else wrong
exited 0 outside factory mode, with the file named as one that could not be fully parsed.

**In v1.25.1: a temporary directory any check cannot make is named, not a failure of the whole
gate.** The scans of a package.json with no lockfile and of a requirements file that does not pin,
the NuGet scan, `--trivy-image`, `--codeql`, and in factory mode the base, the base's ignore files
and the scan of each commit work in a temporary directory under `TMPDIR`. One they could not make
(`TMPDIR` a file, or not writable), or not write in once made (a full disk), stopped the gate with
"the gate itself failed", and no check reported. Now each is a could-not-run line that names the
directory, the error and what was not checked, the other checks report, and nothing is left in
`TMPDIR`. The lines:

- `check_dependencies: 1 package.json file(s) with no lockfile were not scanned at the lowest version
  each range allows — could not make a temporary directory under /tmp/x (ENOTDIR): package.json.`
  The manifests are still named, as before, as ones no scanner read.
- `check_dependencies: the requirements a requirements file does not pin could not be checked at
  their lowest versions — could not make a temporary directory under /tmp/x (ENOTDIR).` Whether a
  file pins every requirement is still judged, from the file.
- `check_dependencies: the NuGet references could not be checked — could not make a temporary
  directory under /tmp/x (ENOTDIR).`, which named the `mkdtemp` call before.
- `trivy (IMAGE): the image was not scanned — could not make a temporary directory under /tmp/x
  (ENOTDIR).`
- `codeql: the source was not analysed — could not make a temporary directory under /tmp/x
  (ENOTDIR).`; for files or directories that could not be copied into it, a path too long there
  among them, `codeql: 2 path(s) could not be copied to a temporary directory under /tmp/x
  (ENAMETOOLONG) — a.py, lib/ — so they were not analysed.`; and for a directory of the project that
  could not be listed, `codeql: 1 director(ies) could not be listed (EACCES) — private/ — so what
  they hold was not analysed.` Before, CodeQL left such a file or directory out with nothing said, so
  a `--codeql` run that passed can now exit 3.
- `factory: the base 0123456789ab could not be read (could not make a temporary directory under
  /tmp/x (ENOTDIR)), so what predates this change cannot be told apart from what it added. Not
  judged: the exemptions and snapshot entries it granted itself, code it wrote or moved where no
  check looks, its edits to the workflows and to the agents' instruction files, the dependencies it
  added, routes exempt by name that it added, files it wrote that the secret scan could not read,
  and directories it set aside with an ignore rule. The commits between the base and the head were
  not scanned for credentials, and the requirements were read as they are now, so an edit to them
  was not caught.` A base that could not be extracted for another reason says the same now, and so
  does a base ref that could not be resolved, whose line named only the exemptions and the
  requirements before. The checks that do not need the base still run.
- The base's ignore files and the scan of each commit give the lines they gave for any other error,
  "the base's ignore files could not be read, …" and "the commits between the base (…) and the head
  were not all scanned for credentials — …", with the directory and the error.

Each is in the class its check's other could-not-run lines are in, none of them one the local hook
warns on: the hook blocks on them as CI does. `wolfproof known` judges no entry a scan that did not
happen could have produced, so none is removed: an entry for a PyPI advisory needs the requirements
scan as well as the lockfile scan to have run.

The injection check also reads the path in semgrep's error for a temporary file of its own as semgrep
quotes it, so a `TMPDIR` with a letter outside ASCII, a quote or a backslash in its name is
recognised. Any other operating system error semgrep gives for a file, one that names no file or a
path outside `TMPDIR`, names the file as not checked with the whole error ("semgrep failed with an
operating system error (No space left on device)"). A syntax error is still a file that could not
be fully parsed, whatever its source says. A file semgrep fails for either in the helper pass is
named for its calls to helpers ("so request data 1 file(s) pass to a project helper was not checked:
app.js."). Before, a failure in the helper pass alone was not mentioned. A file named in any of these
ways makes the run exit 3, where a project with nothing else wrong exited 0 outside factory mode.

**In v1.25.1: a machine without terraform gets a could-not-run line for each Terraform root, not
a blocking finding.** terraform-guard answers each root with a refusal, "terraform is not installed
or not on PATH. Install it with `brew install hashicorp/tap/terraform` and retry.", and the gate
reported that as a blocking finding about the configuration, exit 1. Now each root gets
`terraform_plan(infra): terraform is not installed or not on PATH, so terraform-guard neither planned
nor scanned this configuration, and none of its rules ran.`, with how to install Terraform under it,
and the run is incomplete: **exit 3 where it was 1**, in factory mode too. **The local pre-commit hook
now warns and lets the commit through where it blocked**, as it does for the other tools a machine
can lack, unless something else blocks, or the project's own configuration names terraform-guard
(`controls.terraform-guard`). The gate reads that answer this way only when it is the whole of what
terraform-guard said and the gate confirms it: the gate cannot start terraform either, with none on
`PATH` or one that is not executable. terraform-guard can give the same answer with terraform
installed, so where the gate can start terraform the answer is a finding, as before, and so is any
other refusal from terraform-guard. The patterns that class this line and CodeQL's line for a
missing query suite as a part of this machine now match the gate's own lines exactly. A root whose
name holds "): " cannot be told apart from the rest of the line, and its line blocks in the hook.

### In v1.25.2

**In v1.25.2: the gate runs its tool probes, its Python syntax check and git from outside the
project's control, and passes checkov only the settings that choose what it reports.**

- The tool versions in `--json` and `--version`, and the Python syntax check, come from tools
  started at the root of the file system, given absolute paths, and not in the directory the gate was
  started in. The versions are the tools', wherever the gate runs.
- The gate's git commands take every setting that names a command for git to run from your own
  configuration, global and system, and not from the repository's or from a checked-out submodule's.
  A repository whose own configuration sets a filter driver (other than Git LFS's) can now show
  files as changed that did not show before, in the uncommitted-work check and in factory mode's
  comparison with the base. The Action's fetch of the base in factory mode is one of those commands:
  it uses your own ssh command, proxy and credential helpers, never the `ext::` transport, and the
  repository's `remote.<name>.uploadpack` no longer applies. It does not fetch into submodules,
  whatever `fetch.recurseSubmodules` or `submodule.recurse` says, and each fetch is stopped after
  ten minutes, which is factory mode's exit 3 when the commits it needed are not in the checkout. A
  checkout that could fetch only through a credential helper set in the repository's own
  configuration now gets factory mode's exit 3 for commits that are not all in the checkout.
  `actions/checkout` keeps its token as a header, not a helper, and is not affected.
- Where that cannot hold, the run says so. A git older than 2.31 does not read the settings the gate
  passes it (Ubuntu 20.04 ships 2.25), and a repository configuration git cannot read is not taken
  as one that sets nothing: either gives a `git: the project's own git settings were not kept from
  git — …` line, could-not-run, which is a note in the default mode and exit 3 in factory mode. A
  filter the repository marks required (`filter.<name>.required`, as git-crypt does) stops git when
  its command is not run. git asks for it only for a file that changed, or was touched, since the
  index was written; then the uncommitted-work check says `uncommitted work: not checked, because
  git needs the filter "<name>" …`, exit 3 in both modes, where it used to pass or block, and
  factory mode's copy of the base says the same. Set that filter in your global git configuration
  for the gate to use it.
- checkov reads `.checkov.yaml` or `.checkov.yml` from the directory it scans and the one it is
  started in. The gate reads those files first, and starts checkov only when every setting in them is
  one that chooses what checkov reports, which leaves out `quiet` and
  `skip-resources-without-violations` (listed in
  [What it checks](checks.md#infrastructure)). A file that sets anything else, or that is not one
  YAML mapping of settings, means checkov is not started for that scan, and its line says why:
  `checkov (infra): did NOT run to completion (not started: .checkov.yaml is a checkov configuration
  file, and it sets "…"; …)`, and the same for CloudFormation, ARM and Bicep templates and for
  Dockerfiles. Like a checkov that fails, that is an advisory in the could-not-run class, which
  blocks only where a factory policy makes it block. A `skip-check` in the file is honoured as before.
  With no checkov on PATH the file is not read, and each scan says checkov is not installed, as
  before.

**In v1.25.2: the agent loop's file tools stay out of git's own directory, and a commit runs
under the hook the run began with.** `write_file` and `delete_file` refuse a path inside a `.git`
directory, at any depth and in any case, by the name given or where a symbolic link leads (a link to a
nested repository's `.git` included), and one inside the repository's git directory wherever a
`.git` file points. `write_file`, `delete_file` and `read_file` refuse a path that a symbolic link
leads out of the project. The refusals of a suppression file (`.gitleaksignore` and the others), of
`node_modules` and of a control the configuration names now read where a path really leads, and in any
case, as well as the name given, so a link in the project to one of them is refused. `git_commit` commits with the `core.hooksPath` in effect when the tools
were set up, the one the loop set or the repository's own, passed on git's command line; with neither,
the repository's own hooks directory (`.git/hooks`). When that
directory is inside the project (husky, or the user's own), `write_file` and `delete_file` refuse the files
in it; when it is the project's top directory, the hook names there; when it is husky's
`.husky/_`, also the hooks its stubs run, such as `.husky/pre-commit`. `write_file` now writes a new
file and renames it over the old one, keeping its mode, so a hard link in the project is replaced
rather than written through; a file it may not write (read-only) is refused, as before. If the
setting changed during the run, it is set back, and the commit's output says so; when it cannot be
(git's configuration is locked, or a file it includes sets the value again), the output says that
instead, and the commit still runs under the hook. A repository made
during the run commits under the loop's hook. `git_commit` also runs git as the gate's own git
commands run, with each setting that names a command for git to run (a filter, `core.fsmonitor`)
taken from your own configuration and not the repository's, read again at each commit. That covers
the checked-out submodules too, including one whose git directory is a directory of the project, and
the git commands the commit hook runs. Git LFS's standard commands still run. A filter the
repository's configuration marks as required stops `git add`, and the output names it and says that
nothing was committed. Nothing changes for the gate run on its own, or for
`wolfproof init`.

### In v1.26.0

**In v1.26.0: `wolfproof sandbox` runs the gate in a container.** `wolfproof sandbox
<project-dir> [task-file]` runs the same gate in a container built from `sandbox/Dockerfile`: the
project mounted read-only and judged in a copy, no network unless `--network=full`, no home directory,
no Docker socket, your own user with no capabilities (never root), and memory, CPU, processes and time
capped. It never builds or pulls the image: a missing one is exit 3 with the command that builds it. The exit code
is the gate's; a container that did not start, was killed, or ran out of time is exit 3 with a line
starting `sandbox:`. Ctrl-C and SIGTERM stop the container with the command. With no network the
dependency scan, `terraform init` for a root with providers, and the Go build for modules not in the
project are could-not-run. Inside the image, and nowhere else, the Go build uses the image's Go
(`WOLFPROOF_SANDBOX=1` and a file only the image has); a `go.mod` asking for a newer one is
could-not-run, naming both. The gate run outside the sandbox does not change. → [Running it in a container](sandbox.md)

### In v1.26.1

Six of these changes find something v1.26.0 missed, so **a project that passed can fail**: helpers in
JavaScript and TypeScript, helpers called with type arguments, two helpers of one name, unsafe loaders in
Python, Ruby and PHP, Go handlers without a name, and open ports in more AWS resources. Four false alarms
are gone: two in Go, one in PHP and one in Terraform. On the 48 calibration applications, the four
controls and wolfproof itself, no authentication finding changed.

**In v1.26.1: JavaScript and TypeScript helpers are followed however they are written.** Request
data passed to a helper of the project's that runs it in a shell, SQL, an evaluator or a file path
now blocks when the helper is an arrow function, async or not, a typed one or a function expression,
as it does for a `function` declaration, and when it is set on `this` and called through `this` in the
same file. A callback passed in the same call no longer makes that call an advisory. **A project that
passed can fail on this.** The finding names the call and the helper; pass the value as a parameter or
an argument list, or check it before the call.
What a name means is now read from its scope. A call is an advisory, where the same name could block
before, through a parameter that has the helper's name, unless the helper is its default; a variable of
that name that holds something else, such as the helper wrapped; a name imported from an outside package
the project depends on; or `this.run(x)` where no object is given the function `run`. A variable or a
member of `this` that is given the helper, as in `const run = lib.run` or `this.run = run.bind(this)`,
is the helper, and still is where it is given something else too: `null` first, a placeholder, or the
other side of `lib.run || other`. One such form was only an advisory before and now blocks: a
`function run() {}` that is later given the helper, as in `if (x) run = lib.run`. The exceptions, which
are advisories, are a name with two `function` declarations and a method that the constructor or a field
always replaces, as `this.run = o.run` does. Replaced only in an `if`, or by `o.run || this.run`, it is
still the helper. What an unrelated object has under the name, as in `state.run = false`, changes
nothing, but another class's or object's method of that name keeps `this.run(x)` an advisory. An
imported helper is what its file exports under the name, so `export { safe as run }` is `safe`,
whatever function `run` the file also has. Where the class does not have `run` itself, it is what the
class it extends has, in that file or an imported one, and a harmless function there is not the helper.
A function counts as harmless where it takes nothing, or uses only its own names, packages and what the
language has, and cannot call a function it is given: what else it takes is only read as a value or given
back, and so are the parts of an object it takes apart. Any other can pass the value on, and does not turn
a call that blocked before into an advisory.
Where the class it extends cannot be found, a second method or declaration of the name keeps the call an
advisory, as before. A package of the project's own, as in a workspace, is not an outside one, however
its version is written. A helper that is called, and whose definition could not be read, is reported as
not checked (exit 3). So is a script that wolfproof's own reader fails on: the line gives the file and
the error, and an injection through a helper called or defined there may be only an advisory.
**Some calls that were an advisory, because the project has another function of the helper's name, now
block**, since which one is called is certain:
- a call to a helper in the same file or an imported one, where a function of its name is declared inside
  another function;
- a bare call to a helper, where the calling file also has a method of its name;
- a bare call to an imported helper, also through a file that only passes it on, as an `index.js` does,
  where a third file has a method or a function of its name;
- `this.run(x)` where `run` is set on `this` to a helper of another file, and a third file has a method or
  a function of its name;
- `this.run(x)` where the class it extends has the helper, found in that file or through its imports, and
  the other functions of the name in the project are helpers too;
- a helper imported by a path alias, as `@/lib/shell`, `~/lib/shell` or `lib/shell`, where the path ends
  in that of a file that defines the name, `lib/shell.ts`, whatever other files define.
A helper whose name or module is a word the language keeps for itself is now followed: a PHP method
`list` or `print`, a JavaScript method `class`, a function in a Python file `lambda.py`. A call to one
could be an advisory or go unreported, and several of them ended the helper check with exit 3. A
JavaScript or TypeScript helper that keeps its parameter in a variable another function passes on is
followed too.
Measured on 40 pinned projects, with the two changes below: no advisory became a blocking finding, and
no blocking finding was added or lost. The only new advisories, two, come from the next change. The
scans take longer in projects with many scripts, since more helpers are followed. Timed back to back on
one machine, wolfproof's own repository as the middle of three runs and the others once:

| Project | Before | Now |
|---|---|---|
| wolfproof | 92 s | 196 s |
| CTFd | 156 s | 202 s |
| redash | 166 s | 215 s |
| WebGoat | 114 s | 146 s |
| Jellyfin | 434 s | 489 s |
| Outline | 438 s | 463 s |
| Bitwarden | 1379 s | 1451 s |
| BookStack | 545 s | 443 s |

The longest single Semgrep call was 124 seconds, in CTFd, where the gate stops one at 5 minutes;
the longest there was 110 before. → [What it does not check](checks.md#what-it-does-not-check)

**In v1.26.1: a helper called with type arguments is followed.** In C#, Kotlin, C++, Rust and
TypeScript, a file whose only calls to a helper carried type arguments, such as `Run<int>(x)` or Rust's
`run::<i32>(x)`, was not read for them, and request data passed that way was missed. It now blocks like
`Run(x)`. **A project that passed can fail on this.** On the same projects it added two advisories,
both in Bitwarden's server and both false.

**In v1.26.1: two helpers of one name are told apart in a file with characters outside ASCII, in
every language.** When a file defines a helper's name more than once, as two classes with a `run`
method do, and has accented letters or other characters outside ASCII above them, a call could be
reported as an advisory that named the wrong definition. It now names the right one, and blocks where
the same file without those characters already did. **A project that passed can fail on this.**
On the same projects it added and removed nothing.

**In v1.26.1: Semgrep is stopped whole.** When a Semgrep call reached its time limit, the gate stopped
`semgrep` but not the `semgrep-core` it had started, which went on using the processor while the gate
tried again with fewer files. And when the gate itself was stopped by a signal that reached only the
gate, as `kill` sends one, both went on until they were done. Now everything a Semgrep call started is
stopped with it, and no other Semgrep on the machine is touched. Findings, exit codes and messages do not
change. While Semgrep runs there is one more `node` process, which does the stopping. Ctrl-Z now pauses the
gate but not a Semgrep call that is already running, which goes on until it ends or reaches its time limit;
`fg` carries on with the same result.

**In v1.26.1: more forms of the unsafe YAML and Marshal loaders block, and `unserialize` with no
class allowed does not.** Request data now blocks when it reaches one of these:

- **Python:** `yaml.load` or `yaml.load_all` with `Loader`, `UnsafeLoader`, `CLoader` or
  `CUnsafeLoader`, imported from `yaml` or from the module in it that defines them; `yaml.load_all`
  with no loader; `yaml.unsafe_load_all`; and any of these, `yaml.load` or `yaml.unsafe_load` given the
  data as `stream=`.
- **Ruby:** `YAML.unsafe_load`, `YAML.load_stream`, `Marshal.restore`, the YAML loaders called on
  `Psych`, and all of them written with a leading `::`. `request.headers`, `request.query_parameters`
  and `request.request_parameters` are request data to the code-injection check, as they are to the
  other injection checks.
- **PHP:** `\unserialize($x)`, and `unserialize` given the data by name, as `data: $x`.

**A project that passed can fail on this.** Use `yaml.safe_load` or `Loader=yaml.SafeLoader`,
`YAML.safe_load`, or JSON: `Marshal` has no safe form.
PHP's `unserialize($x, ['allowed_classes' => false])`, which builds no object, no longer blocks; with
any class allowed it does.
On the 16 pinned projects in these languages, no finding changed and the scans took as long as before.
→ [What it does not check](checks.md#what-it-does-not-check)

**In v1.26.1: a Go handler is read whether or not it has a name.** Request data that reaches a
shell, SQL, an outbound request's host or a file path now blocks in a function written in place, as in
`http.HandleFunc("/x", func(w http.ResponseWriter, r *http.Request) { ... })` or
`router.GET("/x", func(c *gin.Context) { ... })`, and in one held in a variable, a map or a field or
returned by another function, as it does in a named handler. A server a test makes for itself, inside a
function that takes `*testing.T`, is not read. **A project that passed can fail on
this.** Pass the value as a query parameter or a separate argument, or check it first.
Measured on 12 open-source projects with Go in them, about 6,700 files: nothing new blocked. There
were five new advisories, all false: four in alist and one in Gitea. The scans took about 5% longer.
→ [Injection](checks.md#injection)

**In v1.26.1: reading a parameter in a Gin handler is not SQL injection.** `c.Query("id")` was
reported as a query built from request data in every named handler that had it, with no database in
sight: it reads the request, and only has the name of a database's `Query`. A query built from what it
returns still blocks. **A project blocked only by this now passes.**
On the same projects 118 such findings went, in six that use Gin, and no other finding did.

**In v1.26.1: a number parsed in Go is not request data, and the error beside it is.** What
`strconv.Atoi`, `ParseInt`, `ParseUint`, `ParseFloat` and `ParseBool` give back is a number or a bool, so
`n, err := strconv.Atoi(r.FormValue("n"))` followed by a command, a query, a URL or a path built from `n` no
longer blocks. Only the SQL and path rules knew that before, and only of `Atoi`. **A project blocked only by
this now passes.** The error holds the text it was given: built into a SQL statement or a path after
`Atoi`, `err.Error()` was missed, and now blocks, as it did in a command or a URL. So was text that has the
number's name further out, as `v` has after `if v, err := strconv.Atoi(v); err == nil { ... }`, or that is in
another entry of the map or slice the number was put in. A number put straight into a map or slice that can
hold text, as in `m["n"], err = strconv.Atoi(s)` with a `map[string]any`, is still taken for request data, and
now in a query or a path as well. **A project that passed can fail on any of these.** Leave the error out of
the query or the path, use the number, not the text, and keep the number in a variable of its own.

**In v1.26.1: a port open to the internet is found in more AWS resources.** The pin moves to
terraform-guard v1.4.0. SSH, Remote Desktop or a database port opened to `0.0.0.0/0` or `::/0`
blocked in `aws_security_group` and `aws_vpc_security_group_ingress_rule`, and passed the plan rules
written another way. It now blocks as well in:

| resource | what blocks |
|---|---|
| `aws_security_group_rule` | an ingress rule open to everyone |
| `aws_default_security_group` | an `ingress` block open to everyone |
| `aws_lightsail_instance_public_ports` | a `port_info` block open to everyone, or with no address range set |
| `aws_gamelift_fleet` | an `ec2_inbound_permission` block open to everyone |
| `aws_eks_node_group` | `remote_access` with an `ec2_ssh_key` and no `source_security_group_ids`: AWS opens SSH on the nodes to `0.0.0.0/0` |

**A project that passed can fail on this.** The finding names the resource and the fix: restrict the
range, or name a security group as the source. The other way, an open UDP range blocks only when it
holds 3389 or covers every port: the other ports on the list are TCP services, so a media server's UDP
range that happens to contain a database port's number no longer does.
→ [terraform-guard v1.4.0](https://github.com/tjwitko/terraform-guard-mcp/releases/tag/v1.4.0)

### After v1.26.1

**After v1.26.1: a file Semgrep gives up on is scanned again, and is could-not-run if it still is not
checked.** Semgrep can stop on one file, or drop its results for it, while the rest of the scan goes
on. Such a file is now scanned again by itself in smaller parts, and what that finds is reported like
any other finding: **a project that passed can fail on it.** What still cannot be checked makes the
run exit 3, with a line that names the file, the reason, the kinds of injection that may be missed and
what each would allow, and the fix: **a project that passed can now be could-not-run.** The second
scans take at most 5 minutes a run, all files together: of two runs measured on one Mac, one with four
such files went from 97 to 397 seconds, and BookStack, with one, from 499 to 758. A slower machine can
take longer. "Could not be fully parsed" is now said only of a file with syntax Semgrep could not
read. For a generated or minified file that has to stay, this line and the one for a code file over
512 KB now give the steps to [skip its folder on
purpose](configuration.md#skipping-a-folder-on-purpose). → [Troubleshooting](troubleshooting.md)

## Keeping current

Dependabot's `github-actions` updater opens a pull request when a new tag is published:

```yaml
# .github/dependabot.yml
version: 2
updates:
  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: weekly
```

Check that the pull request moves **both** references before merging it.

## A control wired in on its own

If you run one of the four servers directly from an editor rather than through the gate, upgrade it
by its own tag — `npm install github:tjwitko/secret-guard-mcp#vX`, or `git pull && npm ci` in a
checkout — and then **restart the editor's MCP client**. A client starts each server once per
session, so a running editor keeps serving the old code until it is restarted, and nothing about
the upgrade tells you that.

## Rolling back

Pin the previous tag and run `npm install`. The stanza and hook a newer release wrote keep working
with an older gate, with one exception: **below v1.1.3, remove the pre-commit hook**. It passes
`--pre-commit`, which older releases do not know, so they run the uncommitted-work check inside the
hook — where a commit in progress always has uncommitted work — and block every commit.

## Coming from agent-gate

The project was called agent-gate until v1.2.0, and the repository moved from `tjwitko/agent-gate`
to `tjwitko/wolfproof`. Git and install URLs under the old name redirect, and every earlier tag is
here. v1.2.0 still accepted the old names; since v1.3.0 they are gone.

To move a project from agent-gate (v1.1.18 or earlier):

1. **Install wolfproof, then run `wolfproof init --upgrade` straight away.** It replaces the
   `agent-gate` markers, stanza command and hook with `wolfproof` ones and keeps the task file.
   Until you do, a stanza or hook that still says `./node_modules/.bin/agent-gate` finds no such
   command — the hook fails closed with exit 3; it does not let the commit through.
2. **Rename `.agent-gate.json` to `.wolfproof.json`.** A project with only the old file exits 3 and
   says so.
3. **Rename `AGENT_GATE_*` variables to `WOLFPROOF_*`.** An old one left set is reported, not read.
4. **Change both `uses: tjwitko/agent-gate…` lines in your workflows to `tjwitko/wolfproof…`.**
   GitHub does not redirect Actions, so the old path fails with "repository not found".

## Notes from earlier versions

These explain behaviour you may meet in an older project or an older copy of the docs.

- **`npx agent-gate` (up to v1.1.16).** The README recommended `npx agent-gate`, a name that was not
  this project's on npm. Where a command is not installed, npx looks its name up on the public
  registry, and when stdin is not a terminal — as in an agent's shell — npm answers its own install
  prompt with yes. Measured from a directory without it, `npx agent-gate .` and
  `npm exec --no -- agent-gate .` queried the registry and exited 1, the gate's code for blocking
  findings, and `npx --no agent-gate --version` printed npm's version and exited 0. This is why the
  README says to run the gate by path. The name `wolfproof` is held on npm by a placeholder until
  the first release there; `npx wolfproof` prints how to install it and exits 3. Running by path
  runs the version the project pinned, makes no request, and exits 127 when nothing is installed.
- **The hook's install check (up to v1.1.16).** The hook tested for `npx`, which is always there, so
  in a clone without `node_modules` it went on to the public registry and exited 1 — blocked, but
  reported as findings. `init --upgrade` replaces it with one that fails closed with exit 3.
- **Control versions not shown (v1.1.1).** v1.1.1 shipped with terraform-guard a release behind its
  own fixes, and nothing in the output said so. Since then every run prints each control's version.
- **Deliberate breaks.** v1.1.2 started failing S3 buckets with no public access block of their own;
  v1.1.4 started failing services whose only authentication was commented out.
- **Scan roots (v1.4.0, v1.4.1).** See [Factory mode → The scan-root rule](factory-mode.md#the-scan-root-rule-in-both-modes).
