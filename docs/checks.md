# What wolfproof checks, and what it does not

The README has the summary. This page has the full detail: what each check blocks on, what it
reports without blocking, what it covers, and the measured failure it exists because of.

The checks fall into two groups:

- **[What scanners miss](#what-scanners-miss)** — controls that are present and do not work. These
  defects live between files, or between the code and what it was asked to do, so a scanner reading
  one file for a known-bad pattern passes them.
- **[The scanner floor](#the-scanner-floor)** — injection, dependency CVEs, secrets,
  infrastructure policy, base images and the build. The checks you would expect, still necessary.

A check that could not run — a scanner missing, a control unreachable — makes the whole run exit 3,
never a pass. So does a code file the checks for its language did not read: one over 512 KB, which
only injection opens (it reads up to 1 MB, and is the one check that reads C and C++), or one that
cannot be opened. The run names the file and exits 3; split it, or move a generated bundle under
`dist/` or `build/`. A JavaScript, TypeScript or Python file over 512 KB only for strings of base64
or hex is read instead: its longest such literals' text is replaced on the same lines until it fits,
every check reads the code around them, and the run names the file above the verdict as read
without its string contents. Only a literal of at least 4 KB is replaced, so a route's path or a
variable's name never is. Any other string may be code, CSV and prose included, and is never
replaced. In factory mode only a literal that decodes to an image, a font, a PDF, audio or video is
replaced, told by the bytes it starts with (not WebAssembly, and not gzip, zip or zlib): a file over
512 KB for base64 or hex of anything else, a CSV say, is skipped there and the run exits 3, as before,
with the reason in the entry. So does a directory that cannot be listed, for lack of permission say: no
check reads what is in it, and the run names it and exits 3. The secret scan reads every file, so a
file of any kind it is not permitted to open is exit 3 as well, whether or not git ignores it. In a git repository, a directory git ignores (the
directory itself, not only what is in it) and
tracks nothing under, such as a container's bind mount, is named above the verdict instead; the
project's own ignore rules decide which those are, so an ignore line can accept one. In
[factory mode](factory-mode.md#exemptions-it-judges) an ignore rule the change itself wrote does
not: it blocks. Code
in a language nothing reads is
named above the verdict, and so is a YAML, SQL or Terraform file over 512 KB. A lockfile the
dependency scanner reads is not listed, whatever its size. `--json` lists every such file under
`skippedFiles`, code or not, and every such directory under `unreadDirectories`.

## What scanners miss

These checks are narrow on purpose. A blocking check that fires on correct code gets switched off,
and then it protects nothing, so each one judges a specific failure shape and reports an answer it
cannot determine as an advisory, not a pass.

### Authentication

Validator: `authentication`.

**Blocks on:**

- a route anyone can call, judged route by route rather than for the project as a whole
- a credential read from the environment and compared with `==` or `!=`, so that when the variable
  is unset the check is vacuous and the endpoint opens (`None != None` is false; so is
  `undefined !== undefined`)
- a credential or signature compared with `==` instead of in constant time

The two comparison findings are about code, not routes, so they block whether or not any route was
read. A comparison is not counted when what it tests is a presence (`!= ''`, `== None`, minified
`==""&&`), the credential's owner (`token_user != request.user`), an action named after a credential
(`TokenActions.RESET_PASSWORD`), a plural or a setting (`httpTokens !== "optional"`,
`token_endpoint_auth_method`), the word inside a longer word (`c.tokenize != fe`), fetch's
credentials mode (`credentials === "include"`), a single character (`token == '"'`), or an
UPPER_CASE constant the source assigns a string literal: a secret written into the source is the
secret scan's finding.
- a signature header that the route accepts and nothing in the project verifies
- a dependency that looks like authentication and isn't — `Depends(get_db)` on every route
  authenticates none of them

**Reports without blocking:** routes exempt by name — probes such as `/health` and credential-issuing
endpoints such as `/login` — and routes counted as protected by a check inside the handler, each one
listed.

The finding names the fix for the framework each open route is written in, and only forms this
check credits. A Flask route on a class is told about a `before_request` hook, on the app or on the
blueprint its `Api` is mounted on, since a check in its methods or a decorator on one is not read.
A Go route is told the form for Gin, Echo, chi or gorilla/mux when its file imports one, and plain
`net/http` otherwise; an Express one, that app-wide middleware goes before the routes and routers
it covers, since Express runs middleware in the order it is registered.

**Covers:** Python (FastAPI, Flask), JavaScript/TypeScript (Express, Fastify, NestJS), Go
(`net/http`, chi, gin, echo, gorilla), Java (Spring), Ruby (Sinatra), C# (ASP.NET Core
controllers and minimal APIs), PHP (Laravel, Symfony), Kotlin (Spring, Ktor).

In JavaScript and TypeScript, a call shaped like an Express route that is an HTTP request is not
read as one: a call whose value is waited for (`await api.post(...)`, `yield`, `.then(...)`), or one
that passes nothing after the path that could be a handler, only strings, numbers, and object or array
literals with no function in them. A request passing a name after the path (`api.post(path, payload)`)
is still read as a route, since the name could be a handler. A route, a `.use(...)`, a setup call with
the app or a NestJS app written in a string or in a template's text is text, and is not read; a
template's `${...}` is code. A quoted string ends at its line's end as well as at its quote, so text
that is not a string but reads as opening one, such as an apostrophe in JSX text, holds no more than
the rest of its line.

In JavaScript and TypeScript, authentication middleware added with `.use(...)` counts for a route
only when it is registered before the route, which is when Express, Koa and Hono run it: on the
route's own object (`app`, a router) before the route is declared, or on the object a router is
mounted on before the router is mounted (`app.use('/api', api)`, `app.use(router.routes())`,
koa-mount's `mount(path, router)`, Hono's `app.route(path, sub)`), or written before the router in
the mount itself (`app.use('/api', requireAuth, api)`). A path given to `.use` limits it to the
routes under that path. A name first in a `.use` of two or more arguments that is made elsewhere,
such as one imported or destructured (`app.use(admin, requireAuth)`), is a path that cannot be read,
and the middleware after it counts for no route, unless the name is authentication middleware, a
router, a function another file exports, or middleware everyone uses imported or required from a
package that exports it (`import cors from 'cors'`, `const bodyParser = require('body-parser')`). A
name written like a path's (`API_PREFIX`, `adminPath`) and not bound to a string is a path that cannot
be read, wherever it is made, unless it is a router, a function another file exports, or
authentication middleware named in more than one word (`JWT_AUTH`, `AUTH_GUARD`); one word in
capitals (`AUTH`, `JWT`) is read as a path. A
router mounted more than once counts as protected only when every mount is. Mounts are followed across files through `require` and `import`, and a function another file
exports and is called with the app (`require('./routes')(app)`, `setupAuth(app)`) is placed where it
is called, and so is what a function it calls with the app registers, however many calls away. Between two files, the file that creates the app runs first: its `.use` comes before
anything a file importing the app registers, and an importing file's `.use` comes after the routes
the app's own file declares. That is so unless the creating file loads the importing file before its
`.use`, by a `require` above it, by a static `import` (which runs before the file's own code), or by
loading a file that loads it in turn: then the importing file's routes are registered first, and the
`.use` does not count for them. A router whose mount is not read, such as one loaded from a computed
path or in a loop, gets no credit from `.use` anywhere else. The middleware is named by its argument
as far as its parameter list (`passport.authenticate(...)`, `requireAuth`, `jwt(...)`, Hono's
`basicAuth` and `bearerAuth`), so an inline function's body is not read for the name. A name counts
when it says it checks a request and nothing else: an authentication word, with at most a verb asking
for it before it (`requireAuth`, `ensureAuthenticated`, `isAuthenticated`, `checkJwt`), a kind of
credential before it (`basicAuth`, `jwtAuth`, `apiKeyAuth`) and a word for middleware after it
(`authMiddleware`, `authRequired`, `jwtCheck`); a name starting with `authenticate` or `authorize`
(`authenticateToken`, `authorizeRoles`); or a token or session verified (`verifyToken`). A name with
any other word does something else with authentication and does not count: a rate limiter for the
sign-in routes (`authLimiter`), or a function that reads who is signed in and turns no one away
(`attachAuthUser`, `populateAuthContext`). A kind of credential after the authentication word names
the credential and not a check (`authSession`, `authToken`), unless a verb or `guard`, `required` or
`check` says so (`verifyAuthToken`, `authTokenGuard`). A value counts by its name or by what made it,
and never when it is made by middleware everyone uses or by a member that sets authentication up
(`const authSession = session({ ... })`, `const passportSession = passport.session()`). A call or
member is named by the last name in it, or by the object for a member such as `auth.required`, and
a member of an object that gathers routers (`routes.auth`, `controllers.auth`, `api.auth`,
`v1.auth`) is a router, not middleware. A member that sets authentication up
(`auth.initialize()`, `auth.init()`, `auth.session()`, `auth.setup()`) does not count, on any object;
express-unless's `auth.unless({ path })`, the check with those paths excepted, does. A name with an
error, logging, audit, extraction or `optional` word (`jwtErrorHandler`, `logAuthenticationAttempts()`,
`extractJwt()`, `auth.optional`) does not count, nor an Express error handler, nor any of passport but
`passport.authenticate`. A router mounted at `/auth`, or a name ending like a router's, is a router,
not middleware. Two objects of one name in one file, such as a `router` made in each of two functions
or an `app` parameter of each of two setup functions, are told apart by the declaration in scope: a
`.use` on one counts only for routes in the span of the same declaration, from a `const`, `let` or
`var` to the name's next one, or over the body of the function whose parameter it is. A NestJS route counts as protected by
an authentication `app.use(...)` with no path on the app `NestFactory.create(...)` makes, which Nest
runs before every route it maps (on every app it makes, where there are more than one, since which
app serves a controller is not read; an app made in a file named for a test, such as
`test/app.e2e-spec.ts`, is not one of them), when it is registered before the app's first `listen(...)` or
`init(...)`: Nest maps the routes then, so a `.use` after it protects none. A `.use` in a file that
imports the app counts only when the file that makes the app does not start it. A Fastify route, and a route in a file that imports Fastify or NestJS
as well as express, counts as protected by an authentication `.use(...)` with no path on its own
instance, before it: in the route's own file, or in the file that creates the instance. Fastify plugins
are not followed, so a `.use` on the instance a plugin is registered on does not count for the
plugin's routes. A `.use` on any other app, object or instance counts for none of these routes. A
route's own middleware is read between its path
and the end of its call, never from the line after it. In Express's chained form,
`router.route(path).get(...).post(...)`, each method's call is read to its own closing parenthesis,
whatever its arguments hold, and each method is judged by what its own call names; `.head` and
`.options` are methods there as `.get` is. A call that never closes is judged from its first lines
and ends the chain. A route call, a `.use` and Hono's `.route(path, sub)` return their app or
router in Express, Koa and Hono, so what is chained after one is registered on the same object:
`app.get('/a', list).delete('/u/:id', remove)` is two routes on `app`, and
`app.get('/a', list).use(requireAuth).delete('/b', remove)` covers `/b` and not `/a`. So is what is
chained after a router being made, `new Hono()`, `new Router()`, `express.Router()`, `Router()` or
`require('express')()`:
Hono's builder form, `export const api = new Hono().use('*', bearerAuth(...)).get('/a', h)`, registers
both on `api`, and a router made with no name is its own object. A route chained after a request,
`api(getState).get('/x', {...})`, or after a call that is not a route, is not one: a route method
handed one argument, `cache.get(key).delete('/k', done)`, begins no chain and ends one. A route
method whose first argument is followed by another begins and continues a chain when that argument
is a string or template beginning with `/`, and, on a router the file makes (`express()`,
`require('express')()`, `express.Router()`, `new Hono()`, `new Router()`, `Router()`, named or not),
when it is a path of another form: a name, a regular expression, an array. A route call on another
object, `client.get('/health', cb)`, does not make it a router. The route it makes is read itself only with a string path. So
`app.get(PATHS.list, list).delete('/u/:id', remove)` reads the DELETE route where the file makes
`app`, and `config.get('a.b', 1).put('/p', cb)` reads none. Koa's router names
DELETE `del` too: `router.del('/u/:id', h)` is a DELETE route in a file that imports Koa, and in a
file that imports no framework in a project where one imports Koa, as the route files a Koa project
hands its router to do. There a `.del` is a route only when it hands a Koa handler written in place
(a function whose first parameter is `ctx` or `context`), or when its object makes another route
or a `.use` in the file, so a helper's `store.del('/sessions/x', cb)` is none. `.del` is no route
elsewhere. A comment or a regular expression in a
route's or a `.use`'s arguments is stepped over, so a quote in one opens nothing. In JavaScript and
TypeScript a comment is not code wherever it starts on its line: `setupRoutes(); // app.use(requireAuth)`
registers nothing, and nor does a `.use` in a block comment opened after code, while a `//` in a
string, a regular expression or a template opens no comment. An inline function among a route's arguments
(`(req, res) => {...}`, `async function (req, res) {...}`, one passed through `asyncHandler(...)`) is
its handler or a middleware written in place, so its body is not read for a name: it is judged by the
[rule for checks inside the handler](#authentication-checked-inside-the-handler). The value of a
Fastify `preHandler`, `onRequest` or `preValidation` option is the route's hook, and is read as one.
A route's arguments run in the order written, so they are read up to the first inline function that
cannot pass the request on: one that uses no parameter from the third on and does not call its
second. Where the second of two parameters is the next step, as in Koa and Hono, handing it to
something passes the request on as well. In Express it is the response, so
`(req, res) => controller.remove(req, res)` is a handler that ends the request. Which of the two
holds is taken from the framework the file names, or else the project's; where that does not settle
it, a second parameter named `res`, `resp`, `response` or `reply` is a response. A middleware named
after such a function never runs, and nor does a check written in a function after it, so neither
counts. This is read for a function that is itself an argument of the route, or an element of an
array that is. One handed to a wrapper (`asyncHandler(async (req, res) => {...})`) counts when it
also ends the response through its second parameter (`res.json(...)`, `res.sendStatus(...)`), or
hands a second parameter of one of those names on. A function of four parameters is an
Express error handler, which a request that has not failed skips, and a function among another
middleware's options (`rateLimit({ handler: ... })`) is not the route's: neither ends what is read.
The keys of Fastify's `route({...})` are in no order, so all of them are read. A word in a string
or a regular expression names no middleware: `cors({ origin: 'requireAuth' })` protects nothing, and
nor does a Fastify `url: '/auth/reset'` or a `matches(/^bearer /)`.
A middleware written in place as a conditional expression (`(req, res, next) => req.isAuthenticated()
? next() : res.sendStatus(401)`) is not read as a check, and its route is reported open.

In Go, a route's own middleware is read from its registration call: the arguments after its path, as
far as the call's closing parenthesis, over as many lines as the call takes; a call that is never
closed is read to its line's end, or to the next route's call on that line
(`http.Handle("/x", requireAuth(h))`, gin's `r.GET("/x", AuthRequired(), h)`, echo's
`e.GET("/x", h, requireAuth)`). Nothing after the call is the route's: not the next route's
middleware, not a handler declared below it. Comments and the contents of strings are not read, so
`withLog("requireAuth", h)` names no middleware, and the body of a `func` literal
passed as the handler is judged by the [rule for checks inside the handler](#authentication-checked-inside-the-handler),
not read for a name. A group's middleware written after the group's routes
(`m.Group("/x", func() {...}, reqToken())`) is not read.

The handler is not middleware, whatever its name: `http.HandleFunc("/x", deleteAuthTokens)` and
gin's `r.GET("/x", authCallback)` name none. Gin runs a route's arguments in the order they are
written, and the last is the handler, so only what is written before it counts: in
`r.DELETE("/x", remove, AuthRequired())` the check runs after the work. Echo's handler is the first
argument after the path, and the middleware after it wraps it. net/http, chi and gorilla/mux take one
handler, which may be wrapped: in `requireAuth(h)` the wrapper counts and `h` does not. Only a name
that is called on something counts there, `requireAuth(h)` or `requireAuth()(h)`. A name handed to
a wrapper is a value, the handler or not (`opts` in `logging(authCallback, opts)`, and
`Config{Wrap: requireAuth}`), and so is a call with no arguments, alone (`newAuthHandler()`) or
handed on (`withLog(newAuthCallback())`, `chain(requireAuth(), h)`): none of them is read. A call
whose result a method is taken from is that method's receiver (`authAPI(db).Delete`) and is not
read, unless what the call returns is called on the handler (`newAuthMiddleware(cfg)(h)`). Where a
called function is declared in the project, with `func` or as a variable given a `func` literal
(`var authCallback = func(cfg Config) ...`), it counts only when one of its parameters is an
`http.Handler`, an `http.HandlerFunc` or a `func(http.ResponseWriter, *http.Request)`, whatever it
is called: `authCallback(cfg)`, declared `func authCallback(cfg Config) http.HandlerFunc`, makes the
handler and is not read, and `NewAuthMiddleware(h)`, declared
`func NewAuthMiddleware(next http.Handler) http.Handler`, counts. A variable declared in a function's
body, with `:=` or `var`, or as one of its parameters or named results, is that function's own: it is the declaration
only for a call in the same block, and a `case` or `default` clause is a block of its own. A
parameter, a named result or a variable declared with a type is read by it: `requireAuth func(http.Handler)
http.Handler`, or a named type declared in the project as one,
`type Middleware func(http.Handler) http.Handler`. Of several names given values together,
`authCallback, n := func(cfg Config) http.HandlerFunc {...}, 1`, each is given its own. A comment in the parameters, or a declaration in a comment, is not read. A call to a function
not declared in the project counts only where its own name, not its package's, ends in an
authentication word or holds one that checks, `middleware` or `wrap` (`middleware.BasicAuth(h)`,
`authmw.RequireAuth(h)`, `jwtauth.Authenticator(h)`, `auth.Required(h)`, `auth.Middleware(h)`), and
never where it begins `new` or `make` (`handlers.NewAuthHandler(db)`): otherwise it is read as making
the handler, so `auth.CallbackHandler(cfg)`, `oauth.Handler(cfg)`, `api.AuthHandler(db)`,
`handlers.OAuthCallback(cfg)`, an undeclared `authCallback(cfg)` and `middleware.NewAuth(h)`,
imported, are reported open. A `ServeHTTP` taken from a call's result,
`auth.Middleware(h).ServeHTTP`, is the handler the call returns, and the call is read as above.
`http.Handle` and `http.HandleFunc` are read this way in a Gin or Echo file too.
A wrapper around a Gin or Echo handler is read the same way, Gin's handler being the last argument
and Echo's the first: `r.GET("/x", requireAuth(handler))`, `e.DELETE("/x", authWrap(h))`, where a
declared wrapper takes a `gin.HandlerFunc` or an `echo.HandlerFunc`. In Gin, where a name comes
before the last argument, that name may be the handler and the last argument run after it. So the
last argument wraps the handler only where it is handed a function, or a variable given a `func`
literal, declared in the project with a `*gin.Context` parameter: `r.GET("/x", logger,
requireAuth(handler))` counts, and `r.DELETE("/x", remove, AuthRequired(cfg))` does not. Where
nothing in the project declares what it is handed, it is read as running after the handler.

A route's own middleware, a `Use`, or a gin `Group` names authentication by a word of a name: `auth`,
`authn`, `authz` or `authed`, or a word that begins `authenticat` or `authoriz` or ends in `auth`,
in any case. So `AuthRequired()`, `gin.BasicAuth(...)`, `jwtauth.Verifier(...)`, `oauth.Middleware()`
and `jwtMiddleware.MiddlewareFunc()` count, and `AuthorHeaders()`, `ListAuthors()` and
`limiter.TokenBucket()` do not. The word counts in the name that runs, the chain's last. A
package, value or field before it counts only where that name checks, is middleware or
`WithConfig`, or says nothing of its own (`New`, `Handler`, `Handle`, `HandlerFunc`, `Wrap`):
`auth.Required()`, `oauth.Middleware()`, `auth.New(cfg)` and `s.Auth.Handler` count, and
`auth.RequestLogger()`, `authz.Audit()`, `auth.RateLimit()` and `webAuth.AllowBasic` do not. A token or an identity counts only with a word that checks it, in the
same name: `VerifyToken()`, `TokenRequired()`, `BearerToken`, `VerifyIdentity()`; not `CSRFToken()`
or `IdentityHeaders()`, and not a CSRF or rate-limit token, whose name holds `csrf`, `xsrf`,
`bucket`, `rate` or `limit` (`ValidateCSRFToken()`, `csrf.RequireToken()`, `CheckRateLimitToken()`).
A JWT counts with a word that checks it or `middleware`, in the same name (`VerifyJWT()`,
`jwtMiddleware.MiddlewareFunc()`), or as a name that is `JWT` or `JWTWithConfig`
(`middleware.JWT(key)`, `middleware.JWTWithConfig(cfg)`). A package named in lower case beginning or
ending with `jwt` counts only where the chain's last name checks, is middleware or is `WithConfig`
(`echojwt.WithConfig(cfg)`, `appjwt.Verify()`); not `jwtutil.Verifier(key).Logger()`, nor `jwtLogger()`, `RedactJWT()`,
`middleware.StripJWT()`, `jwtutil.LogClaims()` or `appjwt.Logger()`. An API key counts as a token
does, with a word that checks it: `requireAPIKey(h)`, `ValidateAPIKey()`; not `APIKeyMiddleware()`
or a bare `apiKey`. A name also counts where its last two words, an `In` aside, are `require` or
`ensure` and who it requires (`user`, `login`, `logged`, `signed`, `principal` or `bearer`, or
`Sign` and `In` read as one word), or who and then `Required`: `requireUser(h)`, `ensureLoggedIn(h)`,
`RequireSignedIn()`, `requireSignIn()`, `RequirePrincipal()`, `LoginRequired()`,
`SignedInRequired()`, `SignInRequired()`. `req` counts as `require` only in a name of two words, `req`
and then a token or a sign-in (`token`, `signin`, `signed`, `login` or `logged`), as gitea writes
its own: `reqToken()`, `reqSignIn`, `reqLogin()`. Since `req` as often names the request, not
`reqUser()`, `reqTokenLogger()`, `reqExploreSignIn()` or `optSignIn`, nor gitea's checks of what a
signed-in caller may do, `reqRepoWriter()`, `reqAdmin()`, `reqOrgOwnership()`. Not `RequiredUser()` or
`loadRequiredUser(h)`, where `Required` describes who, not `RequireUserAgent()`, nor
`MustLoadUser()` or `MustLogin()`, Go's `Must` being a panic rather than a check. A name holding
`no`, `not`, `skip`, `allow`, `optional`, `without`, `bypass`, `disable` or `except` gets neither
this credit nor the API key's: `NoLoginRequired()`, `SkipLoginRequired()`, `SkipAPIKeyCheck()`,
`BypassRequireUser(h)`. A name that only
loads or names the caller, `currentUser(h)`, `identity.Middleware()`, `WithPrincipal(h)` or
`passport.Initialize()`, does not count, nor does one that guards or protects without saying from
what, `Guard(h)` or `csrf.Protect(key)`, nor `BearerMiddleware()` or a bare `accessToken`.
Only the middleware's own name is read, not what is in its brackets, which configures it:
`Logger(authLogger)` and `cors.New(cors.Config{...})` do not count, whatever they are handed, and
nor does `Wrap(authMiddleware)`. A `Use` in a comment or a string is not read. A `func` literal
handed to a `Use` or a gin `Group` is not read for a check, even one that refuses, so it covers
nothing: a credential read and a refusal side by side in it would not show that the refusal stops
what lacks the credential, and a `Use` covers every route after it. Name the middleware as a
function instead (`r.Use(requireAuth)`).

Gin copies a router's middleware into a route when the route is registered, and into a group when
the group is made. So a gin `r.Use(AuthRequired())` counts for the routes registered on `r` after it,
and for the routes of a group made from `r` after it (`api := r.Group("/api")`), and not for a route
registered before it, a group made before it, or another router. A group made with authentication
(`r.Group("/api", AuthRequired())`) covers its routes, and so does one given authentication by a
`Use` as it is made (`api := r.Group("/api").Use(AuthRequired())`), which does not cover the routes on
`r`. Each argument of a `Use` is read, so `r.Use(gin.Logger(), AuthRequired())` counts. Where the routes are registered in a function
the router is passed to (`func Register(g *gin.RouterGroup)`, or a method of a server struct whose
field holds the router), they count as covered when every call of that function that is found is
made after the router's authentication; where the router is one a function returns
(`r := setupRouter()`), when it is covered at each of that function's returns. A function the router
is handed to before the route (`addAuth(r)`) covers it when it calls `Use` with authentication on
that router, itself or through a function it hands the router on to, and a `func` literal given a
name (`setup := func(e *gin.Engine) {...}`) is read as a function. A deferred call runs after the
routes, so `defer r.Use(AuthRequired())` covers nothing. A `Use` counts only where it runs whenever
the route is registered: one inside an `if`, a loop, a `case` of a `switch` or `select`, or a
goroutine (`go r.Use(...)` too) that the route is outside covers nothing after that block, and nor
does a helper that may return before its `Use`. A bare `{ }` block, or a `func` literal called where
it is written, runs in line. A router declared inside one (`r := gin.New()`, `var r ...`), or the
literal's own parameter, is another router, so its `Use` covers no route on the router outside; a
parameter handed a router (`func(e *gin.Engine) {...}(r)`) is that router. A group made again inside such a block
(`api = r.Group("/api", AuthRequired())`) may or may not have been, so only a `Use` after it counts.
Names assigned together (`admin, api := r.Group(...), r.Group(...)`, `r, err := setupRouter()`) are
each read with their own value or result, and a function that returns a router counts only when
every `return` in it returns one that is covered. A route with no such call found is not
covered, and nor is a route on a package-level router whose `Use` is in `init()`. The finding names the file and line of the middleware that covers each
route.

A Fastify route loaded by `@fastify/autoload` with `autoHooks: true` counts as protected by an
`onRequest`, `preParsing`, `preValidation` or `preHandler` hook in the `autohooks` file of its
directory, and of the directories above it when `cascadeHooks: true`, as autoload applies them;
`overwriteHooks: true` drops the parent's hooks where a directory has its own file. The hook must refuse
the caller before any work, and sending the refusal (`reply.code(401).send()`, `reply.unauthorized()`)
ends the request in a hook whether or not it returns. An early `return` on the URL
(`request.url.startsWith('/api/auth/login')`, `=== '/x'`, a list's `.includes(...)`, negated or not)
leaves open the routes whose URL it can match: the autoload `prefix`, then each directory's name unless
`dirNameRoutePrefix: false`, then the route's path. Every route is left open when that URL is not
written out — a prefix from an expression, or the app's own options spread into autoload's while the
app is started by fastify-cli or registered with options — or when the return's condition is not one of
these. A hook added with `addHook` anywhere else counts for every route when its first 120 characters
name authentication; one in an `autohooks` file no longer does.

In C#, a route counts as protected by `[Authorize]` in any form on the action or anywhere in its
controller's class chain, by an attribute class of the project's that derives from
`AuthorizeAttribute` or turns the caller away with 401 or 403, by `RequireAuthorization()` on the
endpoint, on its group, or on the call of the method that mapped it, by `MapControllers().RequireAuthorization()`
or a global `AuthorizeFilter` (controllers only), and by a `FallbackPolicy` that requires an
authenticated user. `[AllowAnonymous]` or `.AllowAnonymous()` overrides all of them, as it does in
ASP.NET, and the finding marks such a route "declared anonymous". `UseAuthorization()` and a
`DefaultPolicy` protect nothing on their own. Not read: Razor Pages, gRPC services and SignalR hubs.

In PHP, a Laravel route counts as protected by middleware on the route, on a group around it, on the
group that includes its route file, or in its controller's constructor. A middleware name is resolved
through the project's aliases and groups (the HTTP Kernel or `bootstrap/app.php`) and counts when it
is Laravel's own (`auth`, `auth.basic`, `can`, `verified`, `signed`) or a class of the project's
that answers 401 or 403, throws an authentication or authorization exception, or redirects to the
login page; `withoutMiddleware` takes one away. A Symfony route counts as protected by
`#[IsGranted]` on the action or controller, `$this->denyAccessUnlessGranted()` in the action, or an
`access_control` rule in `security.yaml`. Not read: plain PHP pages served without a router (DVWA),
Slim, and Symfony's YAML and docblock routing.

In Python, a Flask route counts as protected by a decorator under its route decorator — Flask-Login's
`@login_required`, Flask-Security's `@auth_required` and `@roles_required` and their kind,
Flask-JWT-Extended's `@jwt_required()`, Flask-HTTPAuth's `@auth.login_required`, each when the file
imports it from that library, or a project's own decorator whose wrapper refuses the caller by the
rule for [checks inside the handler](#authentication-checked-inside-the-handler). A decorator above
the route decorator protects nothing, because Flask registers the function before it is wrapped, and
neither does `optional=True`. A `before_request` hook that refuses protects the routes it runs for:
the app's hook every route under the directory of the file the app is made in, a blueprint's
`before_app_request` likewise, a blueprint's own hook its own routes and those of a
flask-restx `Api` mounted on it (`Api(bp)`, `Api(app=bp)`, `api.init_app(bp)` in any file), followed
through `api.add_namespace(ns)` or `api.namespace(...)` and the imports between modules. What an Api
is mounted on is followed back as a registration's target is, so `def mount(target): Api(target)`
is mounted on what each call passes, and a route served through several mounts is protected only
where each is. A name is the one Python reads where it is used: a function's own assignment of it,
else an enclosing function's, else the module's (or one declared `global`), not the first assignment
of that name anywhere in the file. A route the hook
lets through by `request.endpoint` or `request.path` stays open; a hook that lets requests through on
any other condition protects nothing. What a hook is installed on is followed back as a
registration's target is (below), so a hook in `def init_app(app): @app.before_request`, or
`target.before_request(check)`, runs for whatever each call passes, and one on an app imported from
another module runs for that app; one installed on anything not traced to an app or a blueprint
protects nothing. A hook counts only where the code installing it runs: at module level, or in a
function called from code that runs, followed up through its callers (a nested function from inside
the one around it), or in a top-level function that makes a Flask app, which Flask's CLI or the
server calls. A hook in a function never called, only passed as a value, called only from such a
function, or in a method protects nothing. A path rule (`request.path == ...`, `request.path in (...)`,
`request.path.startswith(...)`) is matched against the route's full path: the `url_prefix` its
blueprint is registered with, or else the one in `Blueprint(...)`, a parent blueprint's before it,
and for a flask-restx route the `Api`'s `prefix` and the namespace's path (the one `add_namespace`
gives, else `Namespace(path=...)`, else its name). The blueprint registered and what it is
registered on are followed back to where they come from: a parameter of a top-level function to what
each call passes (its default where the call passes none), a loop variable to the elements of a list
written out, and a call of the project's own function to what that function returns — so
`def init_app(app): app.register_blueprint(bp)` and
`for bp in [create_oauth_blueprint(app), saml]: app.register_blueprint(bp)` are read. A name
assigned what a project function returns (`app = create_app()`, `admin = make_admin()`) or another
name (`staff = admin`) is the app or blueprint that function makes, so a route or hook on the `app`
of a `wsgi.py` belongs to the app made in `create_app`, and a factory's blueprint has the prefix it is
registered with; a factory that returns `Blueprint(...)` or `Flask(...)` directly is read the same
way, and a conditional expression (`Blueprint(...) if ON else Blueprint(...)`, `pa if ON else pb`)
as either of its values. A factory with a `return` not traced to one of these is not known. Each call of a factory makes its own app or blueprint: a hook put on what one call returned
(`b1.before_request(...)`) reaches the routes declared on that name, and those declared inside the
factory or on another of its results only where the factory runs once — one call, not in a loop,
from code that itself runs once. A hook put on the blueprint inside the factory is on every one it
makes. A rule
written as a call of the project's own function (`@routes.route(org_scoped_rule("/login"))`) is read
the same way, its arguments bound to the function's parameters and each `return` read, every branch
alike, so redash's is both "/login" and "/<org_slug>/login"; string literals, f-strings, `+`,
`str.format` and conditional expressions are followed, and a name or `module.NAME` the rule reads
(`BASE + "/one"`, `f"{BASE}/x"`, `settings.PREFIX + "/x"`) is what it is assigned where Python reads
it — every assignment of it in that scope, if there are several. A name also written by `NAME += ...`,
or as `module.NAME = ...` from anywhere, or assigned from the environment or any other call not
followed, is not known. A rule is read as a literal only when the
literal is its whole first argument: `"/a" if ON else "/b"` is "/a" or "/b", and `"/x" + SUFFIX` is
not "/x". Such a route is shown by the path written in it, the first one written. A route's
variables match any value, so a rule for "/docs/intro" opens "/docs/<page>". A path rule reaches every
route whose full path cannot be read — a prefix that is not a literal (`url_prefix=PREFIX` among
them), a rule built from anything else (`os.environ.get(...) + "/x"`), a blueprint registered on a
parameter of a function never called or also passed as a value, of a nested function or a method, or
in a loop over anything but a list written out — and so does a rule whose values are not written out
(`request.path in PUBLIC`). An endpoint rule reaches a route
on a class, whose endpoint is not its first method's name (flask-restx names it `<namespace>_<class>`).
A flask-restx namespace added to more than one `Api` is protected only where each is. Not read: a route registered by a call rather than a decorator —
`add_url_rule(...)`, which is how a `MethodView` is registered, and flask-restx's `add_resource(...)` —
which is not found as a route at all; the methods of a class a route decorator is on (flask-restx's
`@ns.route` on a `Resource`), which are judged neither by their decorators nor by their bodies, so
the route is open unless a `before_request` hook protects it; and a decorator that decides
through a helper call (`if authed(): ...`).

In Ruby, a Sinatra route counts as protected by a `before` filter whose block refuses the caller or
checks a credential. A filter without a path protects every route; one with a path protects the
routes its pattern matches (`before '/admin/*'`, `before '/accounts/:id'`). Not read: a filter
written with a regular expression or a condition, which protects nothing here, and the class a filter
belongs to in a modular app — a filter counts for every route in the project.

A Rails route is read from `config/routes.rb` and the files it draws from `config/routes/`:
`resources` and `resource` with `only:`/`except:`, nested resources, `member`, `collection`, the
verbs with `to:` or `=>`, `match ... via:`, `root`, `namespace`, `scope` (`module:`, `path:`,
`controller:`), `controller`, `concern`/`concerns:`, `with_options` and `draw`. Routes added with `Rails.application.routes.append` or `prepend`, in an initializer say, are read too.
Each route is followed to the controller file Rails would load, in the app its routes file belongs
to (`app/controllers/admin/users_controller.rb` for `admin/users#index`); a controller of the same
name elsewhere, in an engine or under `lib/`, is not it, and a route with none in its own app is not
checked. Its action is a public method,
one made by `alias` or `alias_method`, or a view template found under the controller path of any class
in its chain (`admin/pages`, `admin/base`, `application`), which Rails renders without running a method
that is not public. An action with none of these is a 404, so not a route, unless the controller
includes a module from outside the project, which may define it: then the route is not checked. The route counts as protected by a `before_action` that refuses a caller who is not
signed in, replayed as Rails runs them: through the class chain and included concerns (an
`included do` block, a `class_methods` macro such as Rails 8's `allow_unauthenticated_access`),
`only:` and `except:`, a callback added again replacing the earlier one, and `skip_before_action`
taking it away for the actions it names. An `around_action` counts only when the action cannot run past
its refusal: it runs where the callback yields (`yield`, `block.call`), so a refusal must return or
raise before a later yield, or sit in the other branch of the `if` the yield is in; otherwise the
route is not checked. Every Ruby file is read for what it does to a controller, a file that also
declares routes (`Rails.application.routes.append`) included. A library guard counts by its name: Devise's
`authenticate_<scope>!` for a scope `devise_for` declares, Doorkeeper's `doorkeeper_authorize!`,
Clearance's `require_login`, `http_basic_authenticate_with`, and
`authenticate_or_request_with_http_basic` or `_token`. A callback the project defines earns nothing
by its name (`authenticate`, `require_login`, `verify_api_token!`): it counts when it redirects,
renders 401 or 403, or `head`s one, and that refusal is guarded by a check that is, by its structure,
a sign-in or credential check, read as a handler's guard is read. That is the caller (`current_user`,
a session key that names the user), a signature or secret verified, a raising call named for
verifying a credential (`verify_signature!`, `secure_compare!`, not a bare `verify!`), or a record
found from the `Authorization` header or a cookie read through `cookies.signed`,
`cookies.encrypted` or `cookies.signed_or_encrypted`, on `cookies` or `request.cookie_jar` (a cookie
is sealed by how it is read, never by its name). The header or cookie counts only when its value is
handed to something that can check it, an argument to a call or a key looked up, directly or through
a name given its value (`key = request.headers["Authorization"]; ApiKey.find_by_digest(digest(key))`);
testing that it is there (`unless request.authorization`, `.present?`, `.blank?`, `.nil?`,
`.empty?`) checks nothing. A session key is the server's own, and its presence is the sign-in check.
`refuse unless check`,
`check || refuse`, and `return if check` before the refusal are all read as that guard; a condition
about the request (`unless request.get?`) is not one. The check is read through the values assigned
before it, what the controller's methods and its callbacks written as lambdas or blocks assign to an
instance variable it reads (an earlier callback may fill `@current_user`, as may `self.current_user =`
for an attribute), and the project methods it calls, four steps and sixteen methods deep; a check with
more left to read at that depth is not proven, and nor is one that reads a variable the chain sets or
reads with `instance_variable_set` or `instance_variable_get`, or any variable when one of those is
given a name that is not written out, or when a callback is an object (`before_action UserLoader`,
`before_action Loader.new`) rather than a method named by a symbol or a block, or a callback hands the
controller itself to other code (`UserLoader.call(self)`, `Loader.new(self)`, `yield self`), since
that code is not read here. It earns nothing when any of that reads request input
other than a credential. Every read through `request`, `params` or `cookies`, with `self.` ahead or not, is request input, by any
method or key (`request.raw_post`, `request.body`, `request.remote_ip`, `request.env[...]`, a header),
except the credentials: `request.authorization`, the `Authorization` header, a sealed cookie as
above, and the session. `session[:user_id] || params[:user_id]`
lets the caller choose, and so does a remember-me lookup on a plain cookie,
`User.find_by(auth_token: cookies[:auth_token])`, whatever the column is called. A method whose own
`rescue` clause neither refuses nor raises again refuses nobody.

A callback that refuses access (a redirect, 401 or 403, HTTP authentication, or a raise of anything
but a not-found or bad-request error) under a condition this check cannot prove is about the caller
is not checked, not open, and its line names what the condition rests on when that is request input.
Open is kept for a callback that refuses no unknown caller: one with no refusal in it, one whose
refusal says there is no such thing (a 404 for a record not found, a 410), one that refuses only a
caller it has identified (`redirect_to root_path if signed_in?`), and one added only for a signed-in
caller (`before_action :require_functional!, if: :user_signed_in?`). An action that refuses only under a
condition (`head :forbidden if ...`) still serves when the condition is false, so it is a route. A route inside a Devise `authenticate :user do` block in the routes is protected.
A routing constraint written as a hash or a regular expression is read through; a constraint that may
decide who reaches a route is not. A redirect route runs no controller and is left out.

Reported as not checked, each route by name with the reason: a controller whose class chain leaves
the project, a controller whose constant other code uses outside its own body, in any file (a call
on it such as `PostsController.alias_method`, `X = PostsController`, or passing it as a value, as in
`[PostsController].each`, or a lookup by a name written out, `Object.const_get(:PostsController)` or
`"PostsController".constantize`), together with its subclasses, unless the use is one of the class
methods that only read it (`renderer`, `helpers`, `controller_path`, `action_methods`, `render`); every
controller, when code changes a class it looks up by a name not written out
(`name.constantize.class_eval`, or a variable given the lookup and later reopened, sent a method or
skipped from); every
controller, when code anywhere mentions `_process_action_callbacks` or `__callbacks`, or
`set_callback` or `reset_callbacks` other than for a chain named by a literal symbol other than
`:process_action` (`set_callback :handle, ...` in a class of the project's own); a callback that
refuses under a condition not proven about the caller, as above; a guard that runs or is skipped under `if:` or `unless:` (Devise's
`unless: :devise_controller?` is read as no condition, since it holds in every project controller),
an `only:` the check cannot read (a list in a constant, or options passed in a splat such as
`**GUARD`), a file with a string or other literal that does not close (what follows it was not read),
an authentication-named callback that is not defined in the
project, an action that begins with Pundit's `authorize` (its policy may or may not let an anonymous
caller through), a guard a skip this check does not read may take away (a skip in a loop, through
`send` or with a splat of names, in a class macro that skips that way, or the class changed from
outside its body, in an initializer's `to_prepare` or an `on_load` block; a skip outside every class
body, or on a receiver that is not a class's name as written, may reach every controller), a mounted engine or Rack application, `devise_for` and `use_doorkeeper`, a route
built at run time or in a loop, and a call in the routes file that may declare routes
(`mount_avo`).

In Java, a Spring route's path joins its class's `@RequestMapping` to its own (a mapping with no
path is the class's path, and a nested class takes no prefix from the one around it), and its method
is the one `method =` names. A mapping that names several paths is a route for each, under each path
its class names, in Java and Kotlin. It counts as protected by `@PreAuthorize`, `@Secured` or `@RolesAllowed`
beside the mapping, or by the security configuration. Each method that returns a
`SecurityFilterChain` or `SecurityWebFilterChain`, and each `configure(HttpSecurity)`, is a chain of
its own, with its path rules taken in order as Spring takes them, including those of a method or field
of its file that it names in their place (`authorizeHttpRequests(this::authorize)`, a `Customizer`
field, `authorize(http)`); rules written outside such a method, and named by none, make one chain more.
A chain with no authorization rules (`httpBasic` or `formLogin` alone) checks no access, so it opens
every route it can take. A route counts as protected only when every chain that can take it requires
authentication or a role for it, since which chain Spring tries first is not read. A chain that
names the requests it takes (`securityMatcher("/api/**")`, `antMatcher("/api/**")` on the
`HttpSecurity` builder) can take the routes its patterns match, and every route when its patterns are
not literals; a matcher's own factory inside a rule (`AntPathRequestMatcher.antMatcher(...)`) does not
narrow the chain. Two applications in
one tree are read as one, so a path one of them permits is open in both. In Java and Kotlin, a route
that answers every method is opened by a rule permitting one method, and is not protected by a rule
requiring authentication for one method alone. A rule whose paths are not string literals
(`requestMatchers(PUBLIC_PATHS)`, `requestMatchers(toH2Console())`) may match any route that reaches
it: a permit of that kind opens every route the rules before it do not decide, and a requirement of
that kind protects none. A path, the class's or the method's, that is not string literals
(`@RequestMapping(BASE_PATH)`, `@GetMapping(API + "/users")`) or holds a property placeholder
(`"${api.prefix}/users"`; in Kotlin, a template) is reported with that expression for the path
(`/<BASE_PATH>/{id}`); every chain can take the route, and a chain protects it only where it requires
authentication before it permits any path. A mapping on an annotation type (`@interface`) belongs to
a composed annotation and is not a route. Not read: the routes declared with a composed annotation,
and hand-registered interceptors and filters.

In Kotlin, a Spring route counts as protected by `@PreAuthorize`, `@Secured` or `@RolesAllowed` on the
handler or its class, by an annotation of the project's that an `@Aspect` enforces with 401 or 403
(unless the use says `mandatory = false`), or by the security configuration's path rules, taken in
order as Spring takes them. A Ktor route counts as protected when any `authenticate { }` around it is
required, which is Ktor's own rule: `authenticate(optional = true)` nested inside a required block
does not open it. Routes in a `fun Route.x()` are judged at every call. Not read: hand-registered
interceptors and filters, Spring's functional router, and Ktor's `method(HttpMethod.X) { handle { } }`.

#### Authentication checked inside the handler

A route that nothing outside protects still counts as protected when its own handler checks the
caller, in every language above. A webhook comparing a key in constant time, or a page that sends a
visitor without a session to the sign-in page, used to be reported as open to anyone. The check has
to have this shape, all of it:

- **At the top level of the handler.** A check nested inside another branch protects one path.
- **Before any work.** What may come first: reading into a name (`user = load(id)`, a JavaScript
  destructuring such as `const { email } = request.session.user` whose defaults call nothing, or a
  call named for reading or checking, such as `comment.LoadIssue(ctx)`), a log line, and a branch that only
  refuses or answers an error. A call that may write, a field set, or a branch that does work and
  returns is a path the check never sees: CTFd's email confirmation marks the account verified and
  returns before its sign-in check, so that check is not credited.
- **A condition that tests the caller**, in one of three ways: a secret checked — a constant-time
  comparison (`hmac.compare_digest`, `FixedTimeEquals`, `hash_equals`, `MessageDigest.isEqual`) or a
  call that verifies a signature or token; a credential-named value compared with a configured or
  credential-named one, never with a literal (`sortKey != "date"` is validation) or its own
  confirmation; or the caller's identity — a principal, a signed-in user, a role, or a session key
  that names the caller (`session.get("user_id")`, `session[:user_id]`, `req.session.userId`; not
  `session["nonce"]` or `session.get("setup_git_device")`, which hold sign-in flow state). A name
  assigned earlier in the handler is read through its assignment, and the names in that through theirs,
  up to four steps; a destructured name is read as the property it takes (`const { user } =
  request.session` as `request.session.user`), and a name after `.` is a property, not a local. A call whose name only says it
  authenticates or authorizes counts with a 401, a 403 or the sign-in page, and not with a 404.
- **A refusal that ends the request:** it returns, throws, aborts or halts — with 401, 403, 400,
  404, a redirect or an exception — or the `if` has an `else` that does the work and is the handler's
  last statement.
- **Declared anonymous or not.** `[AllowAnonymous]` says the framework requires no sign-in; a webhook
  in an app whose policy requires one declares it because it checks its own key.
- **A refusal for every failure.** `if !valid || expired` refuses whenever the check fails.
  `if !featureOn && !isAdmin` refuses only while the feature is off, so it is not credited.
- **Refusing the caller who fails.** `if current_user.is_authenticated: return redirect(...)` names
  the caller and turns away the signed-in one, which is how a sign-in or password-reset page keeps
  members out; it is not credited. The direction is read from negation (`!`, `not`), comparison
  (`== null`, `is None`, `!= expected`, `.nil?`) and words for an anonymous caller (`is_anonymous`).

In JavaScript and Go the handler is often named rather than written in place, and the name is read
as the language reads it, from the route's own file: a JavaScript name defined in that file, or
imported under that name from a project module (`import`, `require`, a default export, re-exports,
`mod.handler` for an imported module); a Go function in the route's own package, or `pkg.Handler` in
the package imported as `pkg`. A method value (`svc.handle`, `s.handleX`) is the method of the type
the receiver is made or declared as (`new Svc()`; `&T{}`, `NewT()`, `var s T`, a parameter `s *T`),
else the one method of that name in the file, then in what it imports, then in the project; where two
match, neither is read. A name imported from a package, or not resolved, has no body to read.

A JavaScript handler also counts when it reads a credential header (`req.headers.authorization`,
`req.get('x-api-key')`) and refuses with 401, 403 or a throw. A header named by a constant that the
file holding the handler declares as a string (`req.get(API_KEY_HEADER)` with
`const API_KEY_HEADER = "x-api-key"`; one the file imports is not read) counts only when the refusal
is a 401 or 403 given as the status, or an error named for one (`UnauthorizedError`), in an `if`
whose condition uses the value read, or a variable it was assigned to or
computed into (`if (key !== process.env.API_KEY) return res.status(401).end()`): the value used as a
lookup key, with a `throw` for a cache miss further down, is not a check, and nor is a branch that
only logs or counts the word (`log.warn('unauthorized')`).

A header is a credential header by the words of its name, split at `-`, `_`, `.` and capitals,
an acronym ending before the next word's capital (`X-SSOToken` reads `x`, `sso`, `token`): one
of them is `authorization`, `auth`, `key`, `token` or `secret`, alone, plural, numbered or run
together after a word such as `api`, `access`, `oauth` or `sso` (`x-api-key`, `XApiKey`,
`x-apikey`, `x-auth-token`, `x-access-token`, `x-oauthtoken`). A credential word inside a longer
word does not count: `x-author`, `x-tokenizer` and `x-monkey` name no credential. Nor does one run
together after a word that is not such a prefix, or a name in capitals with nothing to split it at,
which is one word: `x-licensekey` and `XAPIKEY` name no credential in JavaScript or in Go
(`X-API-KEY` does). Node gives header names in lower case, so this is the form a JavaScript handler
usually reads: `req.headers['x-ssotoken']` counts. A CSRF token's header never counts, in any
spelling (`x-csrf-token`, `X-CSRFToken`, `x-xsrftoken`, a FastAPI `csrf_token`): it proves the
request came from the site's own page, not who sent it. The same holds for a header named in
place and one named by a constant, and a header read as a property counts when the property is
the whole name (`req.headers.authorization`, `req.headers.apiKey`, not
`req.headers.authorizationHint`). A Go handler's `r.Header.Get(...)`, or gin's `c.GetHeader(...)`,
is read by the same rule, with `signature` as a credential word too, and the handler must refuse:
`http.StatusUnauthorized` or `http.StatusForbidden`, `WriteHeader(401)`, `http.Error(w, msg, 401)`
with the status written as a number, gin's `c.AbortWithStatus(401)`, `AbortWithStatusJSON` or
`AbortWithError`, or a 401 or 403 written with `c.JSON`, `c.String` or `c.Status` and `c.Abort()` in
the same block, not one in a branch and the other in another. Between them may stand values whose
braces nest up to three deep (`c.JSON(401, gin.H{"error": gin.H{"code": 1}})`); deeper, the two are
not paired. `http.Error`'s arguments before the status are read through calls nested up to two deep
(`fmt.Sprintf("no %s", http.StatusText(code))`). A refusal is read as code: one named only in a
string or a comment (`log.Print("http.StatusUnauthorized")`) refuses nothing, and a header read or a
signature check only in a comment reads nothing. A `func` literal passed as a gin handler or
middleware is read this way too. A FastAPI `Header()` parameter is read by the same rule, and its
words are `authorization`, `api_key`, `token`, `secret` and `credential`.

Each route credited this way is listed in an advisory for a person to confirm, since crediting a
check that is not one is the way this can be wrong in the dangerous direction. Not read: a check in a
helper the handler calls (`require_admin()`), and a check in a base class or filter the readers above
do not know. Those routes stay open; a
[reviewed finding](configuration.md#reviewed-findings) is how to accept one.

On the 29 calibration applications it credits 22 routes, each read against its source: Bitwarden's
three payment webhooks (a query key compared with `FixedTimeEquals`, answering 400), its sponsorship
status (the caller's organisation role, answering "not found") and the policies an invitation shows
(declared `[AllowAnonymous]`, and the invite token validated); kweet's and youkube's
session-checked pages; Gitea's signed artifact URL and eight issue and comment edits (`!ctx.IsSigned`,
403); WebGoat's internal diagnostics; and dvcsharp-api's sign-in and password reset (the reset key
looked up, 400 without it). It credits none of: Jellyfin's splashscreen (refused only while the
feature is off), Bitwarden's job runner (a branch on a job name), pages where signing in is optional,
and a chat socket that gives every visitor a session.

**Why it exists:** "no endpoint authenticates" appeared in five of five preserved reviews and was
still unfixed six runs later. Per route, because one real run authenticated POST and left GET open,
which any project-level "is there auth here" check passes. The unset-credential rule came from a
webhook receiver that authenticated both routes, passed the earlier version of this check, and
served every stored callback to an unauthenticated request.

### Code against its own deployment

Validators: `manifest_contract`, `k8s_manifest`, `iam_contract`.

**Blocks on:**

- an environment variable the code requires — read with no default — that no Kubernetes manifest
  sets
- `${...}` interpolation in a manifest, which Kubernetes never expands and applies as literal text
- a container field such as `resources` placed on the pod spec, which the API server rejects
- an application that serves a health endpoint from containers that declare no probe
- an IRSA role that the annotated ServiceAccount cannot assume; an IRSA annotation that is not a
  role ARN; a trust policy that names a ServiceAccount that does not exist; an annotation naming a
  role the project does not define. A role's trust is read where it is written: inline in
  `assume_role_policy`, or in the `data "aws_iam_policy_document"` it names in the role's own
  directory, including one indexed by a `for_each` key or a `count` index, whose `each.key` in a
  `:sub` condition is that key. An `Allow` statement lets the account in when every condition of it on
  the `:sub` holds (`StringEquals`, `StringEqualsIgnoreCase`, `StringLike`) and no `Deny` covers it
- an attached AWS managed policy that does not exist, which `terraform plan` cannot see because it
  does not resolve managed-policy ARNs — the plan is clean and `apply` fails

**Reports without blocking:** a manifest that pulls in a whole ConfigMap or Secret with `envFrom`,
whose keys cannot be checked; a role annotated onto a ServiceAccount whose trust this check does not
follow (a module output, a variable, a `jsonencode` of a local, a policy document in another
directory) or read (a `:sub` under another operator; a statement, effect or condition not written out; a document
pulled in, a statement of which shares a `sid` with another's, since one of them replaces the other),
named by role as not read, which blocks in factory mode; a managed-policy name this check does not recognise and cannot show is
a near miss for a real one; a YAML file none of the three read — a Helm or Go template, an ERB
template, or one that does not parse — named by file, as one that may hold what the check reads
(its text names a manifest, `kind:` and `apiVersion:`, or for the IAM check the IRSA role
annotation; or one of its template tags could write one: an output tag where a key goes, alone on
its line, over several lines, a tag that does not close or an ERB tag holding `%%>`, a value
whose tag is not one of the shapes known to print one line, which `docs/troubleshooting.md` lists
(an ENV read, a variable path, a local
assigned from one, a literal, a comparison, a filter or method that keeps a scalar), or an ERB control
tag that is not a condition, an `end` or an assignment, or an assignment of anything else; or, read
as YAML with its tags taken
out, it has a `kind` or `apiVersion` key, or the role annotation, or does not parse), which blocks in factory mode, or as
one skipped for a valid reason, which holds nothing the check reads and could write nothing, and
never blocks. A file is a template when an unquoted `{{ … }}` stands where YAML
expects a key, a value or a list item, which is decided from the parsed document: `{{` in a comment,
in a quoted or plain string, or in a block of text (a Prometheus rule, an Argo parameter, `${{ }}`
in a workflow) is text, and the file is read. A file is an ERB template when it does not parse as
YAML and does with its `<% %>` tags taken out; one whose tags parse as they stand is read, the tags as
text. A variable the code requires and no manifest sets is
missing, and blocks, unless a file that was not read could have set it; a file that parsed and holds
no workload never makes it unknown. Render templates with `helm template`, or `erb` for an ERB
template, and run the gate over the output. A document cut short in a way that still parses is read as it stands.

**Covers:** Kubernetes YAML and Terraform on AWS, against the application source beside them.

**Why it exists:** each artifact is correct on its own terms, and the defect exists only in the gap.
A webhook receiver's Deployment set four variables and not the two API keys its code compared
callers against, so applying its manifests as written produced an open endpoint. Another shipped
`arn:aws:iam::${var.account_id}:role/...` as an IRSA annotation, so the role binding could never
resolve. Both plans were clean.

### Workload identity

Control: identity-guard.

**Blocks on:** a workload that authenticates with something it holds — a password, a static cloud
key, a shared token — rather than with an identity, wherever the credential is stored. A password
fetched from a secret manager is still a password.

**Reports without blocking:** heuristic findings.

**Covers:** application code, Kubernetes manifests and Dockerfiles.

**Left out:** what git does not track under `.external_modules/`, the modules Checkov downloads. Where git
cannot say, the directory is left out by name, and an advisory names it (`identity-skipped-by-name`,
not-checked, so it blocks in factory mode).

**Why it exists:** a secret scanner asks whether a credential-shaped string is present. This asks
whether the workload has an identity to authenticate with, so a file with no credential in it can
still fail — and a connection string a secret scanner rightly ignores as a placeholder is a finding
here, because it is password authentication whatever the value.

### Task requirements

Each of these runs only when the task or a [baseline](task-file.md#a-baseline) states the
requirement. Without it, the check reports "not checked". See [The task file](task-file.md) for the
phrasings that switch each one on.

| requirement | validator | blocks on |
|---|---|---|
| immutability | `immutability` | an audit store whose records can be altered; when the task demands immutability, an audit store that cannot be found |
| retention | `retention` | something configured to delete records sooner than the stated period; a store holding the records that has no deletion protection, so one `terraform destroy` ends the period |
| secret rotation | `secret_rotation` | a secret read once and cached for the life of the process |
| tests | `tests`, `code_quality` | a suite that fails when run; no tests at all; test files that import nothing from the project; `mock.patch` targets that do not exist |
| error distinction | `sast`, `code_quality` | a broad `except Exception` that turns the handler's own 400 into a 500 |
| required artifacts | `artifact_presence` | a deliverable the task names — Terraform, Kubernetes manifests, a Dockerfile — that the project does not contain, judged by content rather than filename |

**Reports without blocking:** a retention period the task states and nothing in the project
describes, or an expiry whose horizon cannot be read; a backup window offered as record retention;
an immutability answer that cannot be determined when the task does not demand it.

A DynamoDB TTL is judged as an S3 lifecycle rule is, on the horizon the application writes. The
`ttl` block names the attribute; the check reads every place the application's source (not its
tests) writes that attribute as a key, and parses the whole expression after it. It gives a horizon
only when all of it is a form this reads:

- the current time: `time.time()` or `datetime.now(...)` in Python, `Date.now()` or `new Date()` in
  JavaScript, `DateTimeOffset.UtcNow` or `DateTime.UtcNow` in C#, `time.Now()` in Go, `Instant.now()`
  and the like in Java;
- offsets added or subtracted: a number of seconds (milliseconds beside `Date.now()`),
  `timedelta(days=N)`, `TimeSpan.FromDays(N)`, `Duration.ofDays(N)`, `N * time.Hour`, `.AddDays(N)`,
  `.Add(d)`, `.AddDate(y, m, d)`, `.plus(N, ChronoUnit.DAYS)`, `.plusDays(N)` and the same subtracted. A month is
  the fewest days it can be, or 30 where the task states its period in months;
- arithmetic on numbers and on constants every statement-level assignment of which, in the same
  file, gives the same number, and which is given no other value there (`days -= 89`, a parameter, a loop, an import);
- wrappers that keep the value: `int(…)`, `str(…)`, `Math.floor(…)`, `.ToString()`, `.timestamp()`,
  `.ToUnixTimeSeconds()`, `.Unix()`, `.getEpochSecond()`, `new AttributeValue { N = … }`,
  `AttributeValue.fromN(…)` and the like.

Anything else in it (a conditional, a call this does not know, `min(…)`, a name that does not
resolve, `- grace`) leaves it not established. A variable is read when every assignment of it
in the file is the same expression; a second value, one like `exp -= …`, a parameter or a loop variable
of that name, or one unpacked from several, leaves it not established too.

A write is read where its key is the attribute's name written out, or a name the application
source gives it (`TTL_ATTR = "expires_at"`, or under another by `import { TTL_KEY as k }` or
`const { TTL_KEY: k } = require(…)`; one as common as `name` counts in its own file, its Go package and
where it is imported, an alias in its own file and where it or that file is imported, and an argument's or
a parameter's default in its own file), then `TTL_ATTR: …`, `keys.TTL_ATTR: …`,
`[TTL_ATTR] = …` or `.put(TTL_ATTR, …)`, and a property of that name (`order.expires_at = …`), a shorthand
property (`{ id, expires_at }`), a parameter's default that is a time and a field's default
(`expires_at: int = Field(default_factory=…)`) are writes. One changed in place
(`item["expires_at"] -= …`) leaves the horizon not established. A declaration is not a write: a type
(`expires_at: number | null`), a default of `None`, or a column or field call that sets no value
(`Column(Integer)`). Nor is writing `None` or `null`, which deletes nothing. What a string holds is not code, so a docstring or a template that shows a write is not one.

The name in quotes, or a constant holding it, used in any other way leaves the horizon not established,
since a write through it may not be among those read: handed to a call (`setattr(o, "expires_at", v)`,
`Map.of("expires_at", v)`), or in an update expression (`SET expires_at = :e`, or `SET #e = :e` with
`ExpressionAttributeNames={"#e": "expires_at"}`). Reading it is not such a use: `row["expires_at"]`,
`row.get("expires_at")`, a local given one (`expires_at = int(row["expires_at"])`, or
`const { expires_at } = row` with no default, not from a module), a filter, a list of names. So does a mention in a language whose expressions
this does not read (Kotlin, Rust, Scala, Ruby, PHP and others), a source file that could not be read, or
one over 8 MB that mentions it. A shell script is not read: a table's TTL is configured there by the same
name, and an item written with the AWS CLI is not seen. A key built any other way, or a field a mapper gives the attribute's name
(a Go `dynamodbav` tag, C# `DynamoDBProperty`, Java `DynamoDbAttribute`, a pydantic `alias`, a pynamodb
`attr_name`), is not read: a pass means every write of those kinds was read, not every writer there is.
The shortest write counts, and at or beyond the period records are kept for it and
then deleted; a shorter one blocks. A write is matched by the attribute's name, not by its table: where
another table's TTL has the same attribute, a shorter write is reported as not established, and blocks
until each has a name of its own. So does a TTL with no horizon to read, saying what would
make it readable.

A test suite that cannot be started on this machine — no toolchain, dependencies not installed,
killed at the time limit — is neither: the run exits 3. So is a run that exits 0 and names no test:
`dotnet test` on a solution whose packages were never restored builds nothing, tests nothing and
exits 0, and that is not a pass.

The `tests` check handles every suite it finds, each with its own verdict and the full time limit,
one after another, so the longest the check can take is the limit times the number of suites:

| suite | run with |
|---|---|
| JavaScript, with a `package.json` | the runner it declares, or `node --test` |
| JavaScript, without one | `node --test` |
| Python | `python3 -m pytest` |
| Go, with a `go.mod` | `go test -v ./...` |
| Java, Kotlin | `mvn -B -o test` with a `pom.xml`, or `gradle --offline test` with a `build.gradle` |
| C# | `dotnet test --no-restore`, on the solution or each test project |
| Rust | `cargo test --offline --no-fail-fast` |
| PHP | `vendor/bin/phpunit` or `vendor/bin/pest`, whichever `composer.json` declares |
| Ruby | `bundle exec rspec` for `*_spec.rb`, and Minitest for `*_test.rb`, each file loaded directly |

Each suite runs in the directory of the file that says how to run it, which need not be the root: a Go
service under `services/community` with its own `go.mod`, a Java one under `services/identity` with
its own `build.gradle.kts`, a package with its own `package.json` beside a Go module. For Go that is the
nearest `go.mod` above the tests, since `./...` stops at a nested module, so each module is a suite of
its own. For Maven, Gradle, Cargo, Composer and Bundler it is the outermost build file above them, so a
multi-module build runs every module from the top. For JavaScript it is the outermost `package.json`
that declares a runner, or the outermost one at all, and the runner is looked for in `node_modules/.bin`
there or in a directory above it up to the root, where an npm, yarn or pnpm workspace installs it. C# finds the solution or each test project as
before. A suite below the root is named with its directory (`go test in services/community`). A
`package.json` that declares karma is reported as a suite that runs in a browser, which the check does
not start: exit 3, as any suite that cannot run here. A Gradle build that fails in Gradle itself before
any test (a plugin it could not apply or load, a class missing from its classpath, a version it does not
support), under a major version of Gradle other than the one the project's wrapper names, is exit 3 too,
naming both versions: the plugins of one major version can fail to load under the next, and that says
nothing about the tests. A compiler's error in the project's code (`Compilation failed`, a javac or
kotlinc error line) blocks under any Gradle, and so does a failure that names neither. Go tests under
`testdata/`, `vendor/`, or a directory whose name starts with `.` or `_` are not run: `go test ./...`
does not enter them.

Every runner works offline, against dependencies the project's CI installed: the check never
downloads them, because a Maven plugin, a crate's `build.rs` and an MSBuild target all run code at
build time. Nor does it run a command the project authored — not `./gradlew`, which downloads the
Gradle the project names, and not `npm test`, `rake` or `bin/rails`. A runner the project declares
and has not installed (`jest` in `package.json`, PHPUnit in `composer.json`) blocks: nobody can run
the tests as delivered. Tests with nothing that says how to run them — Java with no `pom.xml` or
`build.gradle`, a `composer.json` or `package.json` that declares no runner, Rust with no
`Cargo.toml`, Go with no `go.mod` — are exit 3 too: the fix is in the project, but no test ran, and a
suite that did not run does not pass. pytest reports each test on its own, so a package missing from
this machine's Python is judged per test: a failure or collection error that is `ModuleNotFoundError`
or `ImportError` ("No module named …") for a package the project declares in a `requirements*.txt`,
`pyproject.toml`, `Pipfile` or `setup.cfg`, by its name or a known import name (`yaml` for PyYAML,
`cv2` for OpenCV), and that is not a module of the project's own, could not run here. When every
failure pytest printed is one, the run is exit 3, naming the install step; when any other test
failed, that failure blocks and the rest is reported beside it. A missing module the project does not
declare blocks, and the finding says it was not matched to a declared package. In a Rails or
Laravel app with front-end tooling, the Ruby or PHP suite runs; it is not hidden behind the
`package.json`.

**Covers:** running tests under `node --test`, jest, vitest, pytest, `go test`, Maven, Gradle,
`dotnet test`, `cargo test`, PHPUnit, Pest, RSpec and Minitest. Finding test
files, and whether they assert something, in JavaScript/TypeScript, Python, Go, Ruby, Java, Kotlin,
C#, Rust and PHP — a `test/`, `tests/`, `spec/` or `__tests__` directory (so Maven's
`src/test/java` and .NET's `MyApp.Tests/`), `*Test.java`, `*Test.kt`, `*Spec.kt`, `*Tests.cs`,
`*Test.php`, or a Rust file with `#[test]`. Whether a test imports the project's own code, in
JavaScript/TypeScript, Python and Ruby; a test that imports only other test files does not count.
C and C++ test files are not recognised. Error distinction in Python. Immutability judges only a
store that names itself an audit log.

**Why it exists:** these requirements were stated in the task and missed in run after run.
Across nineteen runs of an "immutable audit log" task, not one deliverable implemented an
immutability control before review; the model reasoned in its own comments that having no delete
endpoint *was* the control. Retention had zero coverage across about sixteen deliverables, and the
one that addressed it offered an RDS backup window, which is not how long a record survives. A
signing secret memoised from Secrets Manager meant that after rotation the provider's real
callbacks got 401 and the retired key got 200. A deliverable that reported "comprehensive test
coverage" failed three of twelve tests when its toolchain was installed — and those three were
exactly the acceptance criteria.

### Evidence and process

Validators: `artifact_presence`, `uncommitted_work`, and the commit gate.

**Blocks on:**

- a file that exists and is empty — a manifest, a Dockerfile, a `.tf` file — which every check
  reading it would otherwise pass
- work that is not committed
- a commit that changes or deletes a tracked task file

**Why it exists:** told to fix findings in its Kubernetes manifests, a model wrote all five back as
empty files; three manifest-aware checks went quiet at once, because they had nothing left to read.
Work never committed was never seen by whatever runs at commit time. And a task file inside the
repository is a requirement its author can delete.

## The scanner floor

### Injection

Validator: `sast`.

**Blocks on:** request data reaching a shell, a SQL statement, an evaluator, the host of an outbound
request (SSRF), a file path (path traversal) or a C format string; any use of `gets()`.

**Blocks through a project helper** too: request data passed to a function of the project's that
injects it, when the call can only reach that function (see "What it does not check" below).

**Reports without blocking:** a query or command built from a value of unknown origin; a non-literal
C format string; an XML parser that resolves external entities (XXE); exception text sent back to
the caller.

**Covers:** Python, JavaScript/TypeScript, Go, Java, Ruby, C#, Rust, C, C++, PHP, Kotlin — Flask,
Django, FastAPI, Express, `net/http`, gin, Spring, servlets, Rails, Sinatra, ASP.NET Core, axum,
actix-web, Laravel, Symfony, plain PHP's superglobals, Ktor; in C, CGI and sockets; in C++,
cpp-httplib, Crow, Drogon.

`sast` runs Semgrep with this project's own rules. Only the rules that trace data from an HTTP
request to the dangerous call block. A URL whose scheme and host are fixed in the code, with request
data only in the path, is not SSRF and is not reported. A Go handler is read with a name or without
one, except one without a name inside a function that takes `*testing.T`, `*testing.B` or `testing.TB`:
a server a test makes for itself reads what the test sends. Neither `.semgrepignore` nor an inline
`# nosemgrep` hides code from it. A file that is a symbolic link is scanned as the file it points to,
once, when that file is in the project and named as code, and a finding is reported at that file.
This holds for a link into a directory the other checks skip, such as `node_modules` or a declared
fixture: code the project links to as its own is code it runs, so the linked file is scanned and can
block. A link to a file outside the project, or to one not named as code, is named as not checked, and
the run exits 3. A symbolic link to a directory is not walked, as in every other check. Semgrep is
given the files in batches, and a batch it does not finish in 5 minutes is split and tried again,
with smaller batches after it. Files that still do not finish are named, with what the rest of the
scan found, and the run exits 3 ([troubleshooting](troubleshooting.md)). A file Semgrep stops on, or
drops its results for, is scanned again by itself in smaller parts, and what still is not checked is
named, with the kinds of injection it may hide, and the run exits 3. A file Semgrep refuses as a
target, such as one removed while the gate runs, is named the same way, and the rest of its batch is
scanned again.

A finding of SQL injection, command injection, path traversal or SSRF ends with the safe form in
each language it was found in: `db.Query("... = $1", name)` for Go's SQL, for example. Each form
is the line the rule's own samples (`agent/sast-samples`) mark as one it does not flag. An SSRF
form fixes the host, and request data in the path still chooses the path and query on it, so each
adds that the value is checked against an allow-list, and names the standard library's encoding
where there is one.

**How it is calibrated.** The [calibration corpus](development.md#the-calibration-corpus) holds the
rules to known answers at pinned commits:

- Across 22 real applications — about 29,200 files, in every language the rules cover except
  C++ — they block twice, both on Jellyfin's admin endpoint that writes a file where the request
  says, which is what the rule describes.
- In six deliberately vulnerable applications they block 77 times. Each finding was read against the
  application's source, and 70 are real: OWASP's WebGoat (13 of 13), RailsGoat (8 of 8), PyGoat
  (10 of 10) and Juice Shop (8 of 11), DVWA (29 of 33) and dvcsharp-api (2 of 2). The other seven are
  code guarded by a check or a lookup, which taint analysis does not see.
- These counts say what the rules report, not how many of those applications' vulnerabilities they
  miss.

### Dependencies

Control: dep-audit (`osv-scanner`).

**Blocks on:** high or critical CVEs, one blocking line per vulnerable package, naming every
advisory against it with its score and summary, whether the project declares the package itself,
the files it was found in and the versions that fix it; the first line gives the total and dep-audit's
guidance. A package in several lockfiles or manifests is one line, and an advisory against it is
listed and counted once. A
manifest that declares dependencies with no lockfile the
scanner can read. A lockfile covers the manifest beside it, and one in a directory above it only
where that directory names the manifest's as a member of its workspace: `workspaces` in its
`package.json` or `packages` in `pnpm-workspace.yaml` for npm, yarn, pnpm and bun, and
`[tool.uv.workspace]` for `uv.lock`. A workspace pattern the check does not read, such as an
extglob (`+(tools)`), names no directory, and as an exclusion (`!+(tools)`) excludes every
directory, so a manifest only it would name, or that it might exclude, is reported: name and
exclude directories plainly. A `poetry.lock`, `pdm.lock`, `Pipfile.lock` or `pylock.toml` covers
only its own directory, and so does a `requirements*.txt` beside a `pyproject.toml`. So
`tools/package.json` under a root `package-lock.json` that does not name it is a manifest no
lockfile covers, as it would be at the root.

A `package.json` with no lockfile is scanned anyway, at the lowest version each range allows its
direct dependencies (`^4.17.4` is checked as 4.17.4). A high or critical CVE found that way blocks;
an install may pick a later, fixed version, and raising the range's lower bound past the fix settles
it either way. A range with no lowest version is not checked, and the report names it: one with no
lower bound (`<=4.17.20`, or an `||` alternative with none, as in `<2.0.0 || >=3.0.0`, which allows
every 1.x) and one that names no version (`*`, `latest`, a URL or a path), printed without a URL's
user, password, token or query. The `package.json`'s
transitive dependencies are not checked at all, so the missing lockfile still blocks. A
[snapshot](configuration.md#known-findings) can hold both; held, the missing lockfile is an advisory
on every run. A `package.json` that does not parse is not scanned: it is reported with the reason
among the manifests no scanner read, blocks like them, and no dependency entry is judged while it
stands. Other manifests that need a lockfile (Gradle, Cargo, Bundler, Composer,
Pipenv) are not read without one: their versions mostly come from the build, which the gate does not
run. Declaring indirectly counts: a `pyproject.toml` with `dynamic = ["dependencies"]`, or with
dependencies only in a PDM or uv development group, and a `Gemfile` whose declaration is `gemspec`.

**Reports without blocking:** CVEs in an unlocked `requirements.txt`, `go.mod` or `pom.xml`, which
the scanner resolves to minimum-satisfying versions no real install produces. A CVE in a package a
requirements file pins with `==` or `===` (extras and a marker included, a `.*` or a `${...}` not) is
at the version pip installs, and blocks without a lockfile; what the pinned packages require does not.
So does a CVE in a module a `go.mod` of `go 1.17` or later requires, indirect ones and a `replace`'s
version included: from 1.17 go.mod lists the whole build list at the versions that build. Each go.mod
counts for its own requires, on its own `go` line; below 1.17, or for the standard library, it does not.
A go.mod under `testdata/`, which the go command ignores, is not read, and a module a `replace` takes
out of the build is not counted at the version it replaced.

**No severity score:** an advisory with none is judged where a high one is: it blocks where a high CVE
would, is an advisory where one would be, and a [snapshot](configuration.md#known-findings) can hold it.
The Go vulnerability database scores none of its own, so in Go most advisories have no score. It is
never called high: each is marked `(no severity score)` where it is listed, and a count counts the two
kinds apart: `17 finding(s) with no severity score (treated as blocking)` when none has a score, and
`2 finding(s) (1 at or above high severity, 1 with no severity score; treated as blocking)` when some
have; an advisory's count is the same without "treated as blocking". This needs dep-audit v1.2.0 or
later; an earlier one leaves them out.

**Left out:** what git does not track under `.external_modules/` and `.terraform/`, where Checkov and
Terraform download modules. Where git cannot say, the directories are left out by name, and an advisory
names them (`deps-skipped-by-name`, not-checked, so it blocks in factory mode).

osv-scanner matches only what a `requirements*.txt` pins (`==` or `===`). A requirement written as a
range is checked at the lowest version its range allows, as a `package.json` with no lockfile is:
`flask>=0.1` and `flask~=0.1` as 0.1, `flask==0.1.*` as 0.1, `flask>0.1` as 0.1.1. A pin in a
constraints file the requirements file names with `-c` is the version checked, in every file the same
install reads; a file read both with the constraint and without it is checked at both. A pin is left to
osv-scanner where it reads the file, and checked at its pin where it does not: a file without
`requirements` in its own name (`requirements/dev.txt`), one that is a link, and `jinja2 (==2.4.1)`.
A requirement with no lowest version is named as not checked: one with no version (`jinja2`), one with
no lower bound (`flask<2`), and a URL, a VCS reference, or a path that is not a directory of the project,
printed without a URL's user, password, token or query. One whose version is not one this reads is named
alone. A directory of the project (`-e .`, `./lib`) is its own code, and is neither. Every
`requirements*.txt` in the tree is read, and every `.txt` in a directory named `requirements` that holds a
requirement; either is a dependency manifest on its own. A link to one is included, and so is every file one names with `-r`, where
that is a `.txt`, `.in` or `.pip` file inside the project, and so is what it leads to if it is a link; a line
this does not read is named by its number, and the rest of its file is judged. Direct requirements only: what
osv-scanner resolves for them is not reported.
The CVEs found are reported without blocking, as above: pip installs the highest version a range
allows, which may be past the fix. In factory mode the requirements named as not checked, and a
requirements file or a line of one not read, are not-checked, and block.

A `requirements*.txt` that does not pin every requirement is a manifest with no lockfile, and
blocks: pip installs the highest version a range allows, so it installs different code from one
week to the next, as a `package.json` with no lockfile does. Pinned means `==` or `===`, or a pin in
a constraints file that every install reading it names with `-c`; a VCS reference to a branch, or to no
ref, is not pinned, editable or not, and a path or an archive URL is not a range. A `poetry.lock`, `uv.lock`, `pdm.lock`,
`Pipfile.lock` or `pylock.toml` in its directory covers it when it holds every name the file does not pin, and,
but for a `pylock.toml`, when its tool's manifest is there too (`pyproject.toml`, or `Pipfile` for a
`Pipfile.lock`), since nothing installs from it without one. Which of the two an install takes, in a
Dockerfile or a CI step, is not read: `pip install -r` does not read a lockfile, so one covers only a project
that installs from it. The names no one lockfile there holds are named. One that cannot be read holds none. A file with a line that was not read is judged by the rest, unless
it is prose: one with nothing in it that only a requirement can be, and more than one line that is not one, or mostly
such lines. A line pip may read, one with an option, a variable or a path, is not such a line. Nothing of that is judged, and it is named as not read. The finding names the requirements that
are not pinned, and says how to clear it: pin them (`pip freeze`), or generate a lock (`pip-compile`,
`uv pip compile`). A [snapshot](configuration.md#known-findings) can hold it; held, it is an advisory
on every run.

**.NET.** A `.csproj`, `.fsproj` or `.vbproj`, a `packages.config`, a `Directory.Packages.props` and
a lockfile (`packages.lock.json`, `packages.<project>.lock.json`) are dependency manifests. Each
reference is checked at the version NuGet restores for it, which is the lowest its version allows
(`12.0.3`, `[12.0.3, )` and `[12.0.3]` are 12.0.3; `[1.0, 2.0)` is 1.0), so a reference written as a
fixed version restores the same package every time, and a high or critical CVE in it blocks.

What a project restores is also set by the nearest `Directory.Build.props`, `Directory.Build.targets`
and `Directory.Packages.props`, its `.user` file, and any file these import, under any name and in any
directory of the project. MSBuild is not run or followed in its order. A version, a central version or a
`$(Property)` that more than one of those places sets is checked at every value found, and so is one a
condition chooses. A property that may have no value where it is read (set only under a condition, only in
a file nothing imports, or later) is empty there as well: an override that may be empty is checked at the
central version too. There are two exceptions: a property's default (`Condition="'$(V)' == ''"`) is left
out where an item reads the property itself and an unconditional value is set, and of two `Include`s of a
name in a file the first is taken, as NuGet takes it. An import whose path is a function is every file in
the project that it names, and a property whose value is an MSBuild file in the project is an import, since
the SDK imports by several. A reference in a file projects share, and a `GlobalPackageReference`, is that
file's. What a target sets or changes is read; what it runs (`Exec`, a task of the project's own) is not,
by design: that is the build's own code.

Blocks, named, rather than passing unchecked:

- A floating version (`*`, `13.*`) or a range with no lower bound (`[,3.8)`), with no lockfile that holds it. It
  restores the newest version on the day, which is not what was checked.
- A name or a version that does not come to plain text: a property nothing sets or a target's task does,
  an item list (`@(Deps)`), a property function.
- A reference that a target's task adds (`<Output ItemName="PackageReference">`).
- A manifest that does not parse or has a DOCTYPE, one that is a link out of the project, an import of a
  file outside it or by a function that names no file in it, and Paket's files. An import under a condition
  by a path function (`NormalizePath`, `Combine`), whose last part is written out and is the name of no file
  in the project, is an optional file that is not there.
- A `Directory.Build.rsp` or `MSBuild.rsp` at or above a project that takes another file (`@`), or sets a
  property (`-p:`) that a file in the project's reach reads, or that a restore goes by: a version, a path to
  what is imported, central management, the lockfile, the frameworks. What it sets is over what every file does.

A lockfile is scanned as it is, transitive packages included. It covers a project's references only where
its frameworks, its runtime identifiers and its direct entries are exactly the project's, each as the
project asks for it, beside those the SDK itself adds (`FSharp.Core`, `NETStandard.Library`, a trimmed
project's), and it has an entry for each project this one references, through others too, with the packages
that project has: where anything differs NuGet drops the whole lockfile and restores anew, so each reference is
checked on its own. A lockfile with the entries of an SDK from elsewhere is not exactly the project's. A
version written as one version (`12.0.3`, `[12.0.3]`) that the lockfile resolved to another is checked as
written too. A version that nothing in the project sets (one of the SDK's own properties) is taken from the
lockfile. Without one a project's transitive
packages, or those of a file projects share, are not checked, and an advisory names it (not-checked, so
it blocks in factory mode). Commit one with `RestorePackagesWithLockFile`. `bin/`, `obj/`, `dist/`,
`venv/`, `.nuget/` and `.vs/` are read unless git ignores them. A [snapshot](configuration.md#known-findings) can hold each
finding.

**In factory mode, also blocks on** a dependency the change adds that the pipeline did not approve,
for npm, Python and Go: a name the base did not declare, a source other than the registry, a package
new to the lockfile that runs code when installed, and a range that takes any version with no
lockfile. A name is the project's own only where the tool resolves it locally: a path, a workspace
member the covering lockfile links, a Go `replace` to a directory that applies to the requiring
module. A version move that brings a package name the project never had needs approval too, and so
does what a first lockfile brings with a name the base declared. A dependency the project had
comes from where the base took it: moved to another repository, URL, registry or index, the public
registry included, it blocks as a source. A registry or index the base named
and the head no longer names, or names in a weaker role, blocks as a source, and each counts where
the tool reads it. A member of a uv workspace reads the indexes and settings of the workspace's
root. A requirements file that another one includes is also judged as a file a person installs on
its own, with only the options it and the files it includes give. So the index line belongs in the
included file, beside the names it serves: moved there from the file that includes it, it is an
index new to the included file, and names split out into a new included file that has no index
line of its own each block as a source. An npm lockfile entry, or a URL in a `package.json`, that
takes another package's file from a registry blocks as a source, on the public registry and on any
registry the project's files name. Each is approved by name and ecosystem in the
pipeline's allowlist, and a manifest or lockfile the rule cannot read is exit 3
([factory mode](factory-mode.md#dependencies)).

**Covers:** npm, PyPI, Go, Maven, Gradle, Cargo, RubyGems, Packagist and NuGet. The scan runs when
the project has a manifest of one of them, and osv-scanner then reads every format it knows in the
tree; a project with only another ecosystem's manifests (a Swift package, an sbt build) is "not
applicable" for dependencies.

### Secrets

Control: secret-guard (`gitleaks`).

**Blocks on:** credentials hardcoded in any file; a credential-named value assembled from literals —
split, joined, reversed, base64- or hex-encoded. One blocking line per file, naming every credential
in it by line and rule, and marking the ones that matched only a heuristic rule; the first line also
gives the total and secret-guard's remedy. Each credential is a `records` entry too
(`secret:<rule>:<file>:<line>`). A hardcoded credential cannot be reviewed or put in the
known-findings snapshot: it is moved out, or dismissed in `.gitleaksignore`.

**Covers:** every file; assembly detection in Python, JavaScript/TypeScript, Go, Java, Ruby, C#,
Rust, PHP, Kotlin.

**A file it could not read is exit 3.** gitleaks walks past a file or a directory it is not
permitted to read and reports on the rest. secret-guard says what was passed, and the run is
could-not-run, naming each path, whether or not git ignores it: an `.env` of mode 000 is one. So is
a configuration gitleaks cannot load, and a scan it did not finish in 120 seconds. The one path set
aside is a directory git ignores that the gate itself could not list, which is
[named above the verdict](troubleshooting.md).

**The rules** are gitleaks 8.30.1's default rules, read from secret-guard's own copy, whatever
gitleaks binary is installed, and a connection-string rule of secret-guard's. The copy differs from
gitleaks' in one allowlist entry, which dismissed any credential that contained "false", and in its
path allowlist, so that lockfiles, `go.sum`, `.svg`, build wrappers and `.js` files named for a library
are read. In `go.sum`, `generic-api-key` skips a line of exactly the form `<module> <version>
h1:<hash>`; a value of a hash's shape written there is not reported.

**In factory mode, the change's commits as well.** The scan above reads the working tree, so a
credential one commit adds and a later commit removes is not in it. Factory mode also scans what
each commit between the base and the head added, and each commit's message, with the same rules, and a finding blocks, naming
the commit, the file and the line. A `gitleaks:allow` or `.gitleaksignore` entry that exists only
in a commit of the change hides nothing. A checkout without those commits is could-not-run, exit 3.
The default mode reads the tree only. → [Factory mode](factory-mode.md#credentials-in-the-changes-commits)

### Infrastructure

Control: terraform-guard (`terraform`, `checkov`).

**Blocks on:** Terraform plan and policy violations on AWS — a security group or EKS API open to
`0.0.0.0/0`, for instance. SSH, Remote Desktop, a common database port or every port open to everyone
blocks in a security group and its rules, the default security group, a Lightsail instance's public
ports, a GameLift fleet and, for SSH, an EKS node group's remote access. A plan that cannot
authenticate is reported as unscanned, never clean.
A variable with no value is given a placeholder so that a scan-only plan can run, and a rule that
reads an attribute set from one judged the placeholder: each such attribute is named as not checked,
with its variable and rule (not-checked, so it blocks in factory mode), and the deployer's value is
to be supplied and judged by running the gate again. A plan terraform-guard cannot say that of is
reported the same, for every attribute set from a placeholder. An answer of terraform-guard's that is not the
report of a scan is a check that could not run (exit 3).

**Reports without blocking:** checkov's findings on Terraform for any cloud, CloudFormation, ARM and
Bicep. Without checkov a Terraform run says so in one line of information; a checkov that is
installed and did not run is could-not-run.

checkov takes its settings from a `.checkov.yaml` or `.checkov.yml` in the directory it scans and
the one it is started in, as well as your home directory. The project's files are passed to it only
when every setting in them chooses what checkov reports: `check`, `skip-check`, `skip-path`, `framework`, `skip-framework`, `soft-fail`, `soft-fail-on`, `hard-fail-on`, `compact`, `evaluate-variables`, `summary-position`, `mask`, `skip-cve-package`, `output`, `download-external-modules`, `no-fail-on-crash`, `output-bc-ids`, `skip-download`, `include-all-checkov-policies`, `block-list-secret-scan`, `secrets-scan-file-type`, `enable-secret-scan-all-files` and `output-baseline-as-skipped`, with or without the leading `--`. Not `quiet` or `skip-resources-without-violations`: they take out of checkov's output the passed checks and the files it could not parse, which the gate reads to say what was covered.
A file with any other setting, or one that is not a single YAML mapping, means checkov is not started
for that scan, and its line says which file and setting. That is could-not-run, as above. The same
holds for the Dockerfile scan.

**Covers:** blocking: Terraform on AWS; advisory: also CloudFormation, ARM, Bicep.

### Containers

Validator: `dockerfile`.

**Blocks on:** a base image past end of life, in any build stage.

**Reports without blocking:** checkov's Dockerfile rules — no `USER`, no `HEALTHCHECK`. A Dockerfile
that cannot be read is could-not-run, by name: the run exits 3 rather than reading it as a file with
no `FROM`.

**Covers:** official `node`, `python`, `golang`, `ruby`, `php`, `debian`, `ubuntu`, `alpine` and
`eclipse-temurin` images, with dates from [endoflife.date](https://endoflife.date). The OS named in a
language image's tag (`-buster`, `-alpine3.18`) is judged too.

**Why it exists:** `FROM node:14` passed until it did, because the only check confirmed the file was
there.

#### The built image (opt-in)

Runs only when an image is named: `trivy-image` in the Action, `--trivy-image=<ref>` on the command
line. The image is not in the project, so the pipeline builds or pulls it first. The scan uses
Trivy: the Action installs v0.76.0, checked against its published SHA-256; the command line uses the
`trivy` on `PATH`, or `WOLFPROOF_TRIVY`.

**Blocks on:** a vulnerability at `trivy-severity` (`--trivy-severity`, default `HIGH`) or above
that has a fixed version, in the OS packages or the language packages Trivy finds in the image.

**Reports without blocking:** the rest, as a count — no fix yet, or below the severity; an OS past
its end of service life, whose newer vulnerabilities are not in Trivy's database; an OS version
Trivy does not recognise when it found nothing in its packages (Kali reads as Debian `kali-rolling`,
with 0 of 79 packages vulnerable); a warning Trivy carried on past. Factory mode treats the end of
service life as nothing checked, and the other two as a check that could not run.

**Could not run:** Trivy missing, the image not found, or no readable report. The run exits 3.

The scan runs in an empty directory with every severity reported and an empty ignore file, so the
project's `.trivyignore` and `trivy.yaml` are not read. `TRIVY_*` variables pass through only for
registry credentials, database mirrors, the cache and the transport; the rest, such as
`TRIVY_SEVERITY` and `TRIVY_IGNORE_UNFIXED`, are dropped, and the run says which.

### Build

Validator: `build_check`.

**Blocks on:** syntax errors, undefined names, a Go build that fails.

**Covers:** Python, JavaScript, Go.

Go is built in the official `golang` image for the `go` line of the root `go.mod` (and `go.work`):
the newest Go release line when the line asks for that or an older one, and exactly the version it
names when it asks for a newer one. A `go` line that is not a release number, or names a Go with no
image, is a check that could not run. The image is pulled only when this machine does not have it, so a
tag such as `golang:1.27` stays at the patch release first pulled until you pull it again; a CI runner
starts with no images and always pulls. The project is mounted read-only and built in a copy, so
`go mod tidy` and `go build` write nothing into it. A copy that cannot be made whole, such as one with a
file or directory the container cannot read, or a file that changes while it is copied, is a check that
could not run: nothing is built ([troubleshooting](troubleshooting.md)). With a `go.work` at the root,
each module it uses is built, as `go list -m` lists them, with no `-mod` flag and no `go mod tidy`;
without one, the root module's `./...` is, after `go mod tidy`. With neither a `go.mod` nor a `go.work`
at the root, each module below it is built in its own directory the same way, every one whichever
fails, and a module's errors are headed by its directory; the image is chosen from every module's `go`
line. A `go.mod` under `vendor/`, `testdata/`, or a directory whose name starts with `.` or `_`, is no
module of the build, and Go files there are not named, since `go build ./...` does not enter them. Go files in no module, with
no `go.mod` above them, are not built, and are named as a check that could not run. The build writes no
binary (`-o /dev/null`).

A Jinja or Django template named `.js` is not JavaScript, and `node --check` fails on its tags. A file
is set aside when both hold: it is under a `templates/` directory, and `node --check` fails on it at a
statement tag (`{% if %}`, `{% autoescape true %}`, `{%- endfor -%}`), the column node points at being
inside the tag. A file that fails anywhere else is a syntax error, whatever tags it holds, in a comment,
a string or later in the file. It is named in an
advisory (`build-check-js-templates` in factory mode, information) and not reported as a syntax error.
The same file anywhere else, or one under `templates/` with no tag, is a syntax error as before, and a
file that parses is checked as JavaScript whatever it holds.

**Left out:** modules a tool downloaded into the project: a file under `.external_modules/` that git
does not track, and, for the undefined-names pass, under `.terraform/`. A file git tracks there is
the project's own and is read, in a submodule too. Outside a git repository both directories are left out. In a
repository git will not answer for, neither is. An advisory says how many files were left out and
where (`build-check-downloads` in factory mode, information).

### CodeQL (opt-in)

Runs only when asked for: `codeql: true` in the Action, `--codeql` on the command line. The Action
installs the CodeQL bundle 2.27.3 (the CLI with its query packs), checked against its published
SHA-256; the command line uses the `codeql` on `PATH`, or `WOLFPROOF_CODEQL`, which must be the
bundle rather than the CLI alone.

**Licence.** Without a GitHub Advanced Security licence, CodeQL's terms allow it only on a codebase
under an OSI-approved open-source licence, and in CI only when that codebase is hosted on
GitHub.com. wolfproof cannot tell whether yours is, so it is off unless you turn it on.

**Blocks on:** a result at CodeQL's `error` level from each language's `code-scanning` suite, the
one GitHub's code scanning runs by default. CodeQL follows request data across functions and files,
where the injection check's Semgrep rules follow it one function and the project's own helpers. It
also covers what those rules do not, such as reflected cross-site scripting and script injection in
GitHub Actions workflows.

**Reports without blocking:** warnings and notes, one line per query; files CodeQL could not fully
extract, which factory mode treats as nothing checked; an error CodeQL reported and carried on past,
which it treats as a check that could not run.

**Languages:** JavaScript and TypeScript, Python, Ruby, Rust, Java, C#, C and C++, and GitHub
Actions workflows are extracted without a build. Go, Swift, and Java with Kotlin need one, and are
built by CodeQL's autobuild — which runs the project's build tooling, and downloads what the build
needs. Swift only on macOS. PHP is not supported, and the run says so; the injection check still
reads it.

**Could not run:** CodeQL missing, a CLI without the bundle's query suites, a language CodeQL could
not build or extract (the build's own error is quoted), a file that could not be copied for it or a
directory that could not be listed (each named), or no readable SARIF. The run exits 3.

What the project cannot change: the scan reads a copy of the project made by the same walk as the
other checks, so skipped directories, declared fixtures and symbolic links are left out, and a build
writes into the copy. A suppression comment (`// codeql[...]`) is not honoured — it is the code's
author clearing their own finding, as `# nosemgrep` is. A finding is accepted by a
[review](configuration.md#reviewed-findings) instead: `wolfproof review <project> --codeql` lists
the IDs. `CODEQL_*`, `LGTM_*` and `SEMMLE_*` variables, which configure the extractors, are dropped,
and the run says which.

Measured with 2.27.3: each of the 13 corpus fixtures took 10 to 18 seconds, the five in Go built by
autobuild. One had an error-level result, a test runner logging an error message CodeQL traces to a
secret. On this repository CodeQL found two: a regular expression in the authentication check that
backtracked exponentially on a run of decorators, which is fixed, and a log line it reads as
sensitive because an environment variable's *name* contains `SECRET`.

## Where the checks live

The checks live in four control servers, each in its own repository and each installed as a
dependency:

| control | checks | backed by |
|---|---|---|
| [terraform-guard](https://github.com/tjwitko/terraform-guard-mcp) | Terraform plan, policy, and source scanning | `terraform`, `checkov` |
| [dep-audit](https://github.com/tjwitko/dep-audit-mcp) | dependency vulnerabilities, direct vs transitive | `osv-scanner` |
| [secret-guard](https://github.com/tjwitko/secret-guard-mcp) | hardcoded credentials | `gitleaks` |
| [identity-guard](https://github.com/tjwitko/identity-guard-mcp) | workload identity posture | — |

Plus in-process validators: `build_check`, `tests`, `immutability`, `authentication`,
`manifest_contract`, `k8s_manifest`, `secret_rotation`, `retention`, `iam_contract`,
`artifact_presence`, `dockerfile`, `sast`, `code_quality`, `artifact_census`, `uncommitted_work`;
`trivy` when an image is named; and `codeql` when asked for.

## What runs the project's code

Most checks read the project's files. These run its code, or code it chooses, as part of what they
check:

- **The tests**, when the task file asks for tests: the project's own suite, through its runner
  (`node --test`, pytest, `go test`, the runner in `node_modules/.bin` such as jest or mocha,
  Maven, Gradle, `dotnet test`, cargo, PHPUnit, or `bundle exec`). The gate runs no command the
  project defines, such as `./gradlew`, rake or an npm script, but a test suite is the project's code.
- **CodeQL**, when you turn it on (`codeql: true`, `--codeql`): for Go, Swift, and Java with
  Kotlin, CodeQL's autobuild runs the project's build, which means Gradle or Maven (the project's
  wrapper included), `xcodebuild` with its build phases, or `go build`.
- **Terraform**: terraform-guard runs `terraform init`, `validate` and `plan` in each root.
  `init` downloads the providers and modules the configuration names, from wherever it names them.
  `validate` and `plan` run those providers, and `plan` reads every data source, so a
  `data "external"` block runs the program it names. The plan runs with the gate's environment, so
  cloud credentials there, or in `~/.aws`, reach those providers.
- **Go**: `go mod tidy` and `go build` in a `golang` container with network, the project mounted
  read-only. This compiles the project without running it, and fetches the modules `go.mod` names.

So treat a run of wolfproof on a project as running that project's code. Run it on a project you did
not write only where that code can do no harm: in CI, on a runner that holds no secrets you care
about, not on your own machine, where your files, your keychain, a `gh` token and SSH keys are
within its reach. On GitHub, a workflow triggered by `pull_request` gives a pull request from a
fork no secrets and a read-only token; `pull_request_target` runs with the base repository's
secrets, and is not the place to run it.

On your own machine, [`wolfproof sandbox`](sandbox.md) runs the same gate in a container: the project
read-only, no network unless you ask for it, no home directory, no Docker socket. It limits what the
project's code can reach. It does not make the verdict on a hostile project trustworthy.

## What it does not check

Listed so that a clean verdict is read for what it is.

- **In factory mode, what a new dependency is.** The [dependency rule](factory-mode.md#dependencies)
  looks nothing up: what a dependency brings and whether it runs code when installed is what the
  lockfile records, and with none that is not known. It reads npm (`package.json`,
  `package-lock.json`, `.npmrc`), Python (requirements files, `pyproject.toml`, `Pipfile`,
  `uv.toml`, `hatch.toml`, `uv.lock`, `poetry.lock`, `Pipfile.lock`) and Go (`go.mod`, `go.sum`,
  `go.work`). A `package-lock.json` npm reads as one from before npm 7 (a `lockfileVersion` that is not 2
  or more) records no install scripts, so a change that adds or moves packages in one is exit 3. A
  manifest or lockfile that is a symbolic link is not opened, and is exit 3. A
  change to another ecosystem's manifest, or to `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`,
  `setup.py`, `setup.cfg` or `pdm.lock`, is named above the verdict as not checked by it, and so is
  a manifest written under a directory the gate's walks skip or under a declared fixture.

- **Languages outside the coverage above.** Swift, Scala and the rest get the project-wide scans —
  secrets, dependencies, infrastructure — and nothing that reads the code itself. The run says so
  above the verdict. Rust and C/C++ get the injection check, but there is no authentication check
  for them. PHP pages served directly, without Laravel or Symfony routing, have no routes to read,
  so the authentication check reports that it checked nothing.
- **C and C++ tests.** C and C++ test files are not recognised at all, and nothing reads C or C++ for
  whether tests exist, so a task asking for tests gets only an advisory.
- **Injection through a call that cannot be pinned to one function.** Semgrep's open-source analysis
  stays inside one function, so the project's own helpers are summarised first: a function whose
  parameter reaches a shell, SQL, an evaluator or a file path, after the same sanitizers. Request data
  passed to such a helper blocks when the call can only mean that helper — called bare or through
  self/this in the file that defines it, called through its class or module, or called anywhere when
  the project defines the name once — and up to three calls deep, every link held to the same test.
  A call through an object whose type is not known here, a name defined more than once, and SSRF
  through any helper (whether the caller fixed the host cannot be seen across the call) are
  advisories. Measured per language: in Go a call into another package (`store.Find(x)`) is an
  advisory, as is a method call; in JavaScript and TypeScript a helper called through its module
  object (`db.findUser(x)`) is an advisory, and the same helper imported and called bare blocks when
  the import names the file that defines it, by a relative path or an alias that ends in the file's own
  (`@/lib/shell` for `lib/shell.ts`), or the project defines that name once; in C and C++ only
  bare calls are followed. In JavaScript and TypeScript the helper can be a declaration, an arrow
  function or function expression under a name, or a function set on `this`, `exports` or an object,
  and the name means what the nearest scope says. A parameter of the same name whose default is not the
  helper, a variable of it that holds something else, and one imported from an outside package the
  project depends on are not the helper, so the call is an advisory, as is `this.run(x)` where no object
  is given the function `run`. Another function of the name is not the helper either where it uses only
  its own names, packages and what the language has, and cannot call a function it is given: what else it
  takes is only read as a value or given back, and so are the parts of an object it takes apart. Any other
  can pass the value on, and the call blocks if the helper is the project's only method or declaration of
  the name. A variable or a member of `this` that is given the helper (`const run = lib.run`,
  `this.run = run.bind(this)`) is the helper, also where it can hold another value too
  (`let run = null; run = lib.run`, `lib.run || other`). With two `function` declarations of the name, or
  a method that the constructor or a field always replaces, the call is an advisory. What
  an unrelated object has under the name (`state.run = false`) changes nothing, except a method of that
  name in another class or object, with which `this.run(x)` is an advisory. A method the class does not
  have itself is the one of the class it `extends`, where that class can be found. A package is the project's
  own where a `package.json` in the project has that name. A helper there that is called, and whose
  definition could not be read, is reported as not checked, and the run exits 3, as is a script that
  wolfproof's own reader fails on. A value passed by name
  — `run_query(db, name=x)` in Python, `name = x` in Kotlin, `name: x` in C# and PHP — is followed like
  a positional one. Not followed: data that reaches a helper only through a call on an object. Some
  advisories are not injections: Semgrep assumes a function's result carries its arguments' taint, so a
  helper that builds a query with bindings from a value, or an Arel predicate, can be summarised as a
  sink.
- **Other classes of injection.** Shell, SQL, evaluators, SSRF and path traversal are covered, and
  an XML parser configured to resolve external entities is an advisory. The evaluators include the
  loaders that run what they load (`pickle.loads`; PyYAML's `yaml.load` and `yaml.load_all` with no
  loader named or with `Loader`, `UnsafeLoader` or their C versions, and `yaml.unsafe_load` and
  `yaml.unsafe_load_all`, but not `FullLoader`, which builds no arbitrary object since PyYAML 5.4 (the
  dependency check reports the older versions); Ruby's `Marshal.load` and `Marshal.restore`, and `load`, `unsafe_load` and
  `load_stream` of `YAML` or `Psych`; PHP's `unserialize`, unless its options allow no class; Kotlin's
  `ObjectInputStream`), and the calls that choose a
  method or class by name in Ruby (`send`, `public_send`, `Object.const_get`, `constantize`), C#
  (`Type.GetType`) and PHP (`call_user_func`). Cross-site scripting is not covered: templates escape
  by default, so what is worth checking is the escape hatches (`|safe`, `Markup()`,
  `dangerouslySetInnerHTML`, `html_safe`), and that is not written yet. Neither is server-side
  template injection, LDAP injection, open redirect, deserialization by other loaders, or:
  - unsafe reflection beyond those calls: a method, class or module chosen by request data, such as
    Python's `getattr` or `importlib`, Java's `Class.forName` or JavaScript's `require(x)`;
  - mass assignment: a request body bound wholesale into a model, so a caller sets fields such as
    `role`;
  - NoSQL injection: request data used as a MongoDB query or operator;
  - prototype pollution, in JavaScript: a request object deep-merged into a plain object;
  - header and CRLF injection: request data in a response header, a redirect's `Location` or a mail
    header;
  - log injection: request data written unescaped to a log line;
  - XPath injection;
  - a regular expression built from request data: regex injection, and ReDoS.

  [CodeQL](#codeql-opt-in)'s code-scanning suites, the ones that check runs, have queries for each
  of the first five, and for some of the rest: unsafe reflection in JavaScript; mass assignment in
  Ruby; NoSQL injection in JavaScript and Python; prototype pollution in JavaScript; response
  splitting in Java and Python; log forging in C#; XPath injection in JavaScript, Python, Java, C#
  and Go; regex injection in JavaScript, Python, Ruby, Java, C#, Rust and Swift, and ReDoS in the
  same but Rust.
- **Memory safety in C and C++.** Beyond `gets()`, buffer overflows, use-after-free and integer
  overflow are not checked: the patterns that find them flag most C code, and a check that blocks most
  projects gets switched off. A sanitiser build (`-fsanitize=address`) and a fuzzer find them better.
- **Proof that the Go, Rust, Kotlin, C and C++ rules find injection in real code.** They are tested on
  annotated samples and on real projects with none, which shows they do not over-fire; no
  deliberately vulnerable application in those languages is in the calibration corpus, so nothing
  shows they catch a real one. C++ has no real application in it at all.
- **Request data in a C buffer, used in another function.** Free Semgrep does not follow taint into a
  buffer, so a write into one is reported only when the same function passes it to the dangerous call.
- **Rocket, Warp and other Rust frameworks**, and ASP.NET WebForms. Their request types are not yet
  named as sources.
- **Authorisation.** `authentication` checks that a route requires a caller identity, not what that
  caller may then do.
- **The built image, unless it is named.** A Dockerfile's base image is always judged; the packages
  inside a built image are scanned only for `trivy-image` or `--trivy-image`, because the image
  needs a build or a pull. An OS Trivy has no advisories for, such as Kali, can read as clean; the
  run says so when it found nothing.
- **Secrets assembled at run time.** gitleaks reads literals, including credentials that only look
  random, and a credential-named value assembled from literals — split, joined, reversed, base64- or
  hex-encoded — is caught too. A key built by a loop, fetched from somewhere unsafe, or held under a
  name that does not say what it is, is not seen.
- **Blocking infrastructure policy beyond Terraform on AWS and Kubernetes.** Terraform for Azure and
  GCP, CloudFormation, ARM and Bicep get checkov's findings as advisories; none of them can block.
  Pulumi programs are not read as infrastructure at all.
- **Helm templates, until rendered.** A file with an unquoted `{{ … }}` where YAML expects a key, a
  value or a list item is not a manifest yet, so the three checks that read manifests skip it and
  say so. Render it (`helm template`) and run the gate over the output; the workload-identity
  control reads templates as it always did. A template whose every expression is quoted parses as a
  manifest holding those strings, and is read as one. A value inside a quoted string that runs on
  past the value's line, is a key or is in a flow collection, or a value outside quotes in a flow
  collection, a key or where a key could start, can make the file skipped and named instead, since a
  value that prints the quote, a comma or a colon ends the string or the entry, or makes the text
  before it a key, and what follows it becomes keys. One that prints only a number prints none of
  these.
  An ERB file that is not YAML until it is rendered, as a Rails `config/database.yml` with `<% if %>`
  lines is not, is skipped the same way and named as an ERB template; render it with `erb`. A
  skipped file whose text holds no manifest, and none of whose tags could write one, is named as
  skipped for a valid reason and blocks nothing, in factory mode too.
- **Files the secret scan does not read.** Third-party trees, images, fonts, Office files, PDFs,
  `.exe`, gems, rule files, archives, and anything else it takes for a binary file. In
  [factory mode](factory-mode.md#where-the-checks-do-not-look) a change that writes one of these files
  blocks, from what the scan says it left unread and, for a path not on disk, the list the pinned
  secret-guard publishes (`gitleaks/unread-paths.json`). In default mode nothing reports them. A project
  checked out under a path the scan will not enter, such as `vendor/app`, is exit 3: gitleaks tests the
  whole path and would read none of it.
- **Requirements nobody stated.** The task-gated checks run only when the task or a baseline states
  the requirement.
- **A commit made with `--no-verify`.** The hook is a convenience. CI with the gate as a required check
  is the enforcement point.
