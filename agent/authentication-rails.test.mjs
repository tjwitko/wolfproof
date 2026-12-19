import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync } from "fs";
import { tmpdir } from "os";
import path from "path";

import { checkAuthentication, authenticationFailures } from "./authentication.mjs";
import { readRoutes, maskRuby, parseOptions, readStatements, sourceOf, railsRoutes, aroundHoldsBack } from "./authentication-rails.mjs";

function run(files, fn) {
  const dir = mkdtempSync(path.join(tmpdir(), "auth-rails-"));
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

const draw = (body) => `Rails.application.routes.draw do\n${body}\nend\n`;
// The routes a routes file declares, as "METHOD /path c#a", before any controller is read.
const declared = (files) =>
  readRoutes(Object.entries(files).map(([rel, text]) => ({ rel, text })), "config/routes.rb").routes.map((r) =>
    r.why ? `? ${r.method || ""} ${r.path || ""} ${r.why}`.replace(/\s+/g, " ") : `${r.method} ${r.path} ${r.controller}#${r.action}${r.auth ? " [auth]" : ""}`
  );
// What the check makes of each Rails route: "P|O METHOD /path c#a", and the unread lines.
const judged = (files) => {
  const report = run(files, checkAuthentication);
  return {
    routes: report.routes.map((r) => `${r.protectedBy ? "P" : "O"} ${r.method} ${r.route} ${r.to || ""}`.trim()),
    by: Object.fromEntries(report.routes.map((r) => [`${r.method} ${r.route}`, r.protectedBy])),
    unread: report.unread,
    exempt: report.exempt,
    report,
  };
};

// Each declared route in order: P protected, O open, U not checked, - neither.
const marks = (files) => {
  const { report, unread } = judged(files);
  const by = new Map(report.routes.map((r) => [`${r.method} ${r.route}`, r.protectedBy ? "P" : "O"]));
  for (const u of unread) {
    const m = /^(\S+) (\S+) \(/.exec(u);
    if (m) by.set(`${m[1]} ${m[2]}`, "U");
  }
  return declared(files).map((d) => by.get(d.split(" ").slice(0, 2).join(" ")) ?? "-");
};

const APP = "class ApplicationController < ActionController::Base\nend\n";
const ctrl = (name, body, base = "ApplicationController") => `class ${name} < ${base}\n${body}\nend\n`;
const actions = (...names) => names.map((n) => `  def ${n}\n    render plain: "${n}"\n  end`).join("\n");

// --- reading routes.rb -----------------------------------------------------------------------------

test("rails routes: resources, resource, only/except, nesting, member and collection read as Rails declares them", () => {
  const routes = declared({
    "config/routes.rb": draw(
      [
        "  resources :photos, only: %i[index show]",
        "  resources :posts, except: [:destroy, :edit] do",
        "    resources :comments, only: :create",
        "    member do",
        "      post :publish",
        "    end",
        "    collection do",
        "      get 'search'",
        "    end",
        "    get :preview, on: :member",
        "    get 'stats'",
        "  end",
        "  resource :profile, only: [:show, :update]",
        "  resource :session, only: :create do",
        "    get :verify",
        "  end",
      ].join("\n")
    ),
  });
  assert.deepEqual(routes, [
    "GET /photos photos#index",
    "GET /photos/:id photos#show",
    "GET /posts posts#index",
    "POST /posts posts#create",
    "GET /posts/new posts#new",
    "GET /posts/:id posts#show",
    "PATCH /posts/:id posts#update",
    "POST /posts/:post_id/comments comments#create",
    "POST /posts/:id/publish posts#publish",
    "GET /posts/search posts#search",
    "GET /posts/:id/preview posts#preview",
    // A verb inside a resource with no member/collection nests under it, as Rails does.
    "GET /posts/:post_id/stats posts#stats",
    // A singular resource's controller is plural, and it has no id.
    "GET /profile profiles#show",
    "PATCH /profile profiles#update",
    "POST /session sessions#create",
    "GET /session/verify sessions#verify",
  ]);
});

test("rails routes: verbs, the shorthand, namespace, scope, controller, root and match", () => {
  const routes = declared({
    "config/routes.rb": draw(
      [
        "  root to: 'home#index'",
        "  get 'login' => 'sessions#new'",
        "  get 'profile/me', to: 'profiles#me'",
        "  get 'photos/search'",
        "  match 'hooks', via: [:get, :post], to: 'hooks#receive'",
        "  namespace :api do",
        "    namespace :v1, path: 'v1' do",
        "      resources :users, only: :index",
        "      get 'status', to: '/health#show'",
        "    end",
        "  end",
        "  scope module: :admin, path: 'manage' do",
        "    resources :reports, only: :index, controller: 'audit_reports'",
        "  end",
        "  controller :pages do",
        "    get 'about' => :about",
        "  end",
        "  scope controller: 'api/deprecated', action: 'index' do",
        "    get 'api_key'",
        "  end",
      ].join("\n")
    ),
  });
  assert.deepEqual(routes, [
    "GET / home#index",
    "GET /login sessions#new",
    "GET /profile/me profiles#me",
    "GET /photos/search photos#search",
    "GET /hooks hooks#receive",
    "POST /hooks hooks#receive",
    "GET /api/v1/users api/v1/users#index",
    // A leading slash names a controller outside the namespace.
    "GET /api/v1/status health#show",
    "GET /manage/reports admin/audit_reports#index",
    "GET /about pages#about",
    "GET /api_key api/deprecated#index",
  ]);
});

test("rails routes: concerns, with_options, draw, and an `end` aligned under a continuation line", () => {
  const routes = declared({
    "config/routes.rb": draw(
      [
        "  concern :commentable do",
        "    resources :comments, only: :index",
        "  end",
        "  resources :articles, only: :show, concerns: :commentable",
        "  with_options only: [:index] do",
        "    resources :tags",
        "  end",
        "  resources :policies, only: %i[index],",
        "    param: :policy do",
        "      collection do",
        "        patch :acknowledge",
        "      end",
        "    end",
        "  namespace :admin do",
        "    draw :admin",
        "  end",
        "  get 'after', to: 'after#show'",
      ].join("\n")
    ),
    "config/routes/admin.rb": "resources :users, only: :destroy\n",
  });
  assert.deepEqual(routes, [
    "GET /articles/:id articles#show",
    "GET /articles/:article_id/comments comments#index",
    "GET /tags tags#index",
    "GET /policies policies#index",
    "PATCH /policies/acknowledge policies#acknowledge",
    "DELETE /admin/users/:id admin/users#destroy",
    "GET /after after#show",
  ]);
});

test("rails routes: what is not resolved is named, and what runs no code is left out", () => {
  const routes = declared({
    "config/routes.rb": draw(
      [
        "  get '/old', to: redirect('/new')",
        "  get '/users/:id', to: redirect { |p, _| \"/u/#{p[:id]}\" }",
        "  mount Sidekiq::Web => '/sidekiq'",
        "  authenticate :user, ->(u) { u.admin? } do",
        "    mount PgHero::Engine, at: 'pghero'",
        "    resources :reports, only: :index",
        "  end",
        "  devise_for :users",
        "  use_doorkeeper",
        "  constraints(->(req) { req.session[:admin] }) do",
        "    get 'secret', to: 'secret#show'",
        "  end",
        "  constraints(format: :json) do",
        "    get 'feed', to: 'feed#show'",
        "  end",
        "  get \"#{PREFIX}/x\", to: 'x#show'",
        "  get 'rack', to: StatusApp",
        "  mount_avo",
        "  %w[a b].each do |n|",
        "    get n, to: 'letters#show'",
        "  end",
      ].join("\n")
    ),
  });
  assert.deepEqual(routes, [
    "? ANY /sidekiq Sidekiq::Web mounted at /sidekiq, an application this check does not read",
    "ANY /pghero null#null [auth]",
    "GET /reports reports#index [auth]",
    "? the routes Devise generates for :users (sign-in, registration, password reset), whose controllers are not in this project unless `controllers:` names them",
    "? the OAuth routes Doorkeeper generates, whose controllers are not in this project",
    "? GET /secret behind a routing constraint (`->(req) { req.session[:admin] }`) that may decide who reaches it, which this check does not evaluate",
    "GET /feed feed#show",
    "? a route built at run time (an interpolated string), which this check does not evaluate",
    "? GET /rack a Rack application (`StatusApp`), not a controller action",
    "? a call this check does not read as routes (`mount_avo`), which may declare some",
    "? routes inside `each`, which this check does not run",
  ]);
});

test("rails routes: masking keeps strings, symbols and regular expressions out of the structure", () => {
  const text = "get 'a do' => 'b#c', constraints: { id: /\\d+ end/ } # do\nx = %w[do end]\n";
  const m = maskRuby(text);
  assert.equal(m.length, text.length);
  assert.ok(!/\bdo\b|\bend\b/.test(m), m);
  const o = parseOptions("only: %i[a b], to: 'c#d', :as => :e");
  assert.deepEqual(o.options.get("only"), { arr: [{ sym: "a" }, { sym: "b" }], dynamic: false });
  assert.deepEqual(o.options.get("to"), { str: "c#d", dynamic: false });
  assert.deepEqual(o.options.get("as"), { sym: "e" });
  // A heredoc after a word, and the symbol :`, open nothing that runs on.
  const doc = "class A\n  long_desc <<-DESC\n    it's here\n  DESC\n  x.expects(:`).with('y')\n  def z\n  end\nend\n";
  const dm = maskRuby(doc);
  assert.match(dm, /^  def z$/m, dm);
  assert.equal(sourceOf(doc).unclosed, -1);
  assert.equal(sourceOf("x = 'open\ny = 1\n").unclosed, 0);
  assert.equal(sourceOf("=begin\nit's\n").unclosed, 0);
  // A modifier opens no block; an `if` at the start of a statement does.
  const src = sourceOf("return if x\nfoo unless y\nif z\n  bar\nend\nbaz\n");
  assert.deepEqual(readStatements(src, 0, 6).map((s) => [s.line, Boolean(s.block)]), [[0, false], [1, false], [2, true], [5, false]]);
});

// --- judging routes against their controllers --------------------------------------------------------

const DEVISE_APP = {
  "config/routes.rb": draw("  devise_for :users\n  resources :notes"),
  "app/controllers/application_controller.rb": ctrl("ApplicationController", "  before_action :authenticate_user!", "ActionController::Base"),
};

test("rails: Devise's authenticate_user! in ApplicationController protects every action; a skip for one action opens that one", () => {
  const { routes, by } = judged({
    ...DEVISE_APP,
    "app/controllers/notes_controller.rb": ctrl("NotesController", `  skip_before_action :authenticate_user!, only: [:index]\n${actions("index", "show", "create")}`),
  });
  assert.deepEqual(routes, ["O GET /notes notes#index", "P POST /notes notes#create", "P GET /notes/:id notes#show"]);
  assert.equal(by["GET /notes/:id"], "before_action Devise's `authenticate_user!` in ApplicationController");
});

test("rails: a guard with only: protects the actions it names, and no others", () => {
  const { routes } = judged({
    ...DEVISE_APP,
    "app/controllers/application_controller.rb": APP,
    "app/controllers/notes_controller.rb": ctrl("NotesController", `  before_action :authenticate_user!, only: %i[create]\n${actions("index", "create")}`),
  });
  assert.deepEqual(routes, ["O GET /notes notes#index", "P POST /notes notes#create"]);
});

test("rails: added again with only:, an inherited callback runs for those actions alone, as Rails replaces it", () => {
  const { routes } = judged({
    ...DEVISE_APP,
    "app/controllers/notes_controller.rb": ctrl("NotesController", `  before_action :authenticate_user!, only: :show\n${actions("index", "show")}`),
  });
  assert.deepEqual(routes, ["O GET /notes notes#index", "P GET /notes/:id notes#show"]);
});

test("rails: a guard in a concern counts where the concern is included, and a subclass that skips it is open", () => {
  const { routes, by } = judged({
    "config/routes.rb": draw("  resources :notes, only: [:index]\n  resources :pages, only: [:index]"),
    "app/controllers/concerns/authenticated.rb":
      "module Authenticated\n  extend ActiveSupport::Concern\n  included do\n    before_action :require_login\n  end\n\n  private\n\n  def require_login\n    redirect_to login_path unless current_user\n  end\nend\n",
    "app/controllers/application_controller.rb": ctrl("ApplicationController", "  include Authenticated", "ActionController::Base"),
    "app/controllers/notes_controller.rb": ctrl("NotesController", actions("index")),
    "app/controllers/pages_controller.rb": ctrl("PagesController", `  skip_before_action :require_login\n${actions("index")}`),
  });
  assert.deepEqual(routes, ["P GET /notes notes#index", "O GET /pages pages#index"]);
  assert.match(by["GET /notes"], /`require_login` in Authenticated/);
});

test("rails: Rails 8's generated Authentication concern, with allow_unauthenticated_access expanded", () => {
  const { routes } = judged({
    "config/routes.rb": draw("  resource :session\n  resources :notes, only: [:index]"),
    "app/controllers/concerns/authentication.rb": [
      "module Authentication",
      "  extend ActiveSupport::Concern",
      "",
      "  included do",
      "    before_action :require_authentication",
      "    helper_method :authenticated?",
      "  end",
      "",
      "  class_methods do",
      "    def allow_unauthenticated_access(**options)",
      "      skip_before_action :require_authentication, **options",
      "    end",
      "  end",
      "",
      "  private",
      "    def authenticated?",
      "      resume_session",
      "    end",
      "",
      "    def require_authentication",
      "      resume_session || request_authentication",
      "    end",
      "",
      "    def resume_session",
      "      Current.session ||= find_session_by_cookie",
      "    end",
      "",
      "    def find_session_by_cookie",
      "      Session.find_by(id: cookies.signed[:session_id]) if cookies.signed[:session_id]",
      "    end",
      "",
      "    def request_authentication",
      "      session[:return_to_after_authenticating] = request.url",
      "      redirect_to new_session_path",
      "    end",
      "end",
    ].join("\n"),
    "app/controllers/application_controller.rb": ctrl("ApplicationController", "  include Authentication", "ActionController::Base"),
    "app/controllers/sessions_controller.rb": ctrl("SessionsController", `  allow_unauthenticated_access only: %i[ new create ]\n${actions("new", "create", "destroy")}`),
    "app/controllers/notes_controller.rb": ctrl("NotesController", actions("index")),
  });
  assert.deepEqual(routes, ["O POST /session sessions#create", "O GET /session/new sessions#new", "P DELETE /session sessions#destroy", "P GET /notes notes#index"]);
});

test("rails: Clearance's redirect unless signed in counts; the same callback under another condition is not checked", () => {
  const app = {
    "config/routes.rb": draw("  resources :notes, only: [:index, :show]"),
    "app/controllers/application_controller.rb": ctrl(
      "ApplicationController",
      '  include Clearance::Controller\n\n  def redirect_to_signin\n    response.headers["Cache-Control"] = "private"\n    redirect_to sign_in_path\n  end',
      "ActionController::Base"
    ),
  };
  const ok = judged({ ...app, "app/controllers/notes_controller.rb": ctrl("NotesController", `  before_action :redirect_to_signin, unless: :signed_in?\n${actions("index", "show")}`) });
  assert.deepEqual(ok.routes, ["P GET /notes notes#index", "P GET /notes/:id notes#show"]);
  assert.match(ok.by["GET /notes"], /`redirect_to_signin` unless: :signed_in\? in NotesController/);
  const odd = judged({ ...app, "app/controllers/notes_controller.rb": ctrl("NotesController", `  before_action :redirect_to_signin, unless: :beta?\n${actions("index")}`) });
  assert.deepEqual(odd.routes, []);
  assert.match(odd.unread[0], /^GET \/notes \(config\/routes\.rb:2, notes#index\): before_action `redirect_to_signin` unless: :beta\? in NotesController refuses only under a condition this check does not evaluate$/);
  // Whatever the callback is called: a refusal under a condition not proven about the caller is not
  // open either.
  const bounce = judged({ ...app, "app/controllers/notes_controller.rb": ctrl("NotesController", `  before_action :bounce, if: :closed?
${actions("index")}

  private

  def bounce
    redirect_to root_path
  end`) });
  assert.deepEqual(bounce.routes, []);
  assert.match(bounce.unread[0], /before_action `bounce` if: :closed\? in NotesController refuses only under a condition this check does not evaluate$/);
  const preview = judged({ ...app, "app/controllers/notes_controller.rb": ctrl("NotesController", `  before_action :redirect_to_signin, unless: -> { params[:preview] }
${actions("index")}`) });
  assert.match(preview.unread[0], /refuses, on a condition that rests on `params\[:preview\]`, request input that is not a credential$/);
});

test("rails: a guard under if:, or skipped under one, is not checked; unless: :devise_controller? is the guard as written", () => {
  const cases = [
    ["  before_action :authenticate_user!, if: :private_mode?", /runs only when \(private_mode\?\)/],
    ["  before_action :authenticate_user!\n  skip_before_action :authenticate_user!, if: :public?", /is skipped when \(public\?\)/],
    ["  before_action :authenticate_user!, only: ACTIONS", /an `only:`\/`except:` this check does not read/],
  ];
  for (const [line, why] of cases) {
    const { routes, unread } = judged({ ...DEVISE_APP, "app/controllers/application_controller.rb": APP, "app/controllers/notes_controller.rb": ctrl("NotesController", `${line}\n${actions("index")}`) });
    assert.deepEqual(routes, [], line);
    assert.match(unread.find((u) => /notes#index/.test(u)), why, line);
  }
  const { routes } = judged({
    ...DEVISE_APP,
    "app/controllers/application_controller.rb": ctrl("ApplicationController", "  before_action :authenticate_user!, unless: :devise_controller?", "ActionController::Base"),
    "app/controllers/notes_controller.rb": ctrl("NotesController", actions("index")),
  });
  assert.deepEqual(routes, ["P GET /notes notes#index"]);
});

test("rails: a class chain that leaves the project, a missing controller, and an undefined guard are not checked", () => {
  const { routes, unread } = judged({
    "config/routes.rb": draw("  resources :sessions, only: :new\n  resources :ghosts, only: :index\n  resources :notes, only: :index\n  resources :tasks, only: :index"),
    "app/controllers/application_controller.rb": APP,
    "app/controllers/sessions_controller.rb": ctrl("SessionsController", actions("new"), "Devise::SessionsController"),
    "app/controllers/notes_controller.rb": ctrl("NotesController", `  before_action :require_admin_login\n${actions("index")}`),
    // A callback that says nothing about the caller, defined nowhere, changes nothing.
    "app/controllers/tasks_controller.rb": ctrl("TasksController", `  before_action :set_locale_from_gem\n${actions("index")}`),
  });
  assert.deepEqual(routes, ["O GET /tasks tasks#index"]);
  assert.deepEqual(unread, [
    "GET /sessions/new (config/routes.rb:2, sessions#new): SessionsController inherits from Devise::SessionsController, which is not in this project, so what runs before its actions is not known here",
    "GET /ghosts (config/routes.rb:3, ghosts#index): no app/controllers/ghosts_controller.rb declaring its controller in the app this routes file belongs to",
    "GET /notes (config/routes.rb:4, notes#index): `require_admin_login` is not defined in this project, so whether it refuses a caller is not known here",
  ]);
});

test("rails: Devise's authenticate_<scope>! counts only for a scope devise_for declares", () => {
  const files = (routes) => ({
    "config/routes.rb": draw(routes),
    "app/controllers/application_controller.rb": APP,
    "app/controllers/notes_controller.rb": ctrl("NotesController", `  before_action :authenticate_admin!\n${actions("index")}`),
  });
  assert.deepEqual(judged(files("  devise_for :admins\n  resources :notes, only: :index")).routes, ["P GET /notes notes#index"]);
  const none = judged(files("  resources :notes, only: :index"));
  assert.deepEqual(none.routes, []);
  assert.match(none.unread[0], /`authenticate_admin!` is not defined in this project/);
});

test("rails: an action with no method and no template is not an endpoint; a template makes it one; a private method does not", () => {
  const { routes } = judged({
    "config/routes.rb": draw("  resources :notes"),
    "app/controllers/application_controller.rb": APP,
    "app/controllers/notes_controller.rb": ctrl("NotesController", `${actions("index")}\n\n  private\n\n  def destroy\n    Note.delete_all\n  end`),
    "app/views/notes/show.html.erb": "<%= @note %>\n",
    "app/views/notes/_form.html.erb": "partial\n",
  });
  assert.deepEqual(routes, ["O GET /notes notes#index", "O GET /notes/:id notes#show"]);
});

test("rails: a callback that sets the user and never refuses is not a guard", () => {
  const { routes } = judged({
    "config/routes.rb": draw("  resources :notes, only: :index"),
    "app/controllers/application_controller.rb": ctrl(
      "ApplicationController",
      "  before_action :authenticate\n\n  def authenticate\n    @user = User.find_by(token: params[:token])\n  end",
      "ActionController::Base"
    ),
    "app/controllers/notes_controller.rb": ctrl("NotesController", actions("index")),
  });
  assert.deepEqual(routes, ["O GET /notes notes#index"]);
});

test("rails: lambdas, HTTP authentication, http_basic_authenticate_with, a raising check and a return-if guard", () => {
  const base = { "config/routes.rb": draw("  resources :notes, only: [:index, :show]"), "app/controllers/application_controller.rb": APP };
  const cases = [
    ["  before_action -> { doorkeeper_authorize! :read }", ["P", "P"]],
    // Doorkeeper only when a token was sent: anyone without one passes.
    ["  before_action -> { authorize_if_got_token! :read }\n\n  def authorize_if_got_token!(*scopes)\n    doorkeeper_authorize!(*scopes) if doorkeeper_token\n  end", ["O", "O"]],
    ["  before_action :api_token\n\n  def api_token\n    authenticate_or_request_with_http_token do |token, _|\n      ApiKey.exists?(token: token)\n    end\n  end", ["P", "P"]],
    ["  http_basic_authenticate_with name: 'a', password: ENV['P'], except: :index", ["O", "P"]],
    ["  before_action :verify_hook\n\n  def verify_hook\n    Rotator.new(ENV.fetch('HOOK_ID')).secure_compare!(params[:hook_id])\n  end", ["P", "P"]],
    // `return if C` then a refusal is read as `unless C ... refuse`, credited when C is a credential
    // check by its structure: a signature verified, not a predicate the project names valid_signature?.
    [
      "  before_action :validate_webhook_key\n\n  def validate_webhook_key\n    return if verify_signature(request.authorization, ENV.fetch('HOOK_KEY'))\n    logger.warn 'bad'\n    render plain: 'no', status: :unauthorized\n  end",
      ["P", "P"],
    ],
    // What the check rests on is read through `request` by any method, `raw_post` included: only the
    // Authorization header, a sealed cookie and the session are credentials.
    [
      "  before_action :validate_webhook_key\n\n  def validate_webhook_key\n    return if verify_signature(sig, request.raw_post)\n    logger.warn 'bad'\n    render plain: 'no', status: :unauthorized\n  end",
      ["U", "U"],
    ],
    [
      "  before_action :validate_webhook_key\n\n  def validate_webhook_key\n    body = request.body.read\n    return if key.valid_signature?(sig, body)\n    logger.warn 'bad'\n    render plain: 'no', status: :unauthorized\n  end",
      ["U", "U"],
    ],
    ["  before_action :check_beta\n\n  def check_beta\n    return if beta?\n    render plain: 'no', status: :forbidden\n  end", ["U", "U"]],
    // with_options hands its only: to each callback inside it.
    ["  with_options only: :show do\n    before_action :set_role\n    before_action :verify_access\n  end\n\n  def set_role\n    @role = Role.find(params[:id])\n  end\n\n  def verify_access\n    @role.policy.verify_access_token!(@jwt)\n  end", ["O", "P"]],
    // A callback's name earns nothing: what it runs is judged, and `decode!` is not a credential check.
    ["  before_action :verify_webhook_signature!\n\n  def verify_webhook_signature!\n    Webhook.decode!(request.raw_post, ENV.fetch('HOOK_KEY'))\n  end", ["O", "O"]],
    ["  before_action :load_payload!\n\n  def load_payload!\n    Webhook.decode!(request.raw_post, ENV.fetch('HOOK_KEY'))\n  end", ["O", "O"]],
    // A bare return ahead of the check lets those requests through to the action.
    ["  before_action :authenticate_user\n\n  def authenticate_user\n    return if request.format.json?\n    redirect_to login_path unless current_user\n  end", ["U", "U"]],
    ["  before_action :authenticate_user\n\n  def authenticate_user\n    return if Rails.env.development?\n    redirect_to login_path unless current_user\n  end", ["U", "U"]],
    ["  before_action :authenticate_user\n\n  def authenticate_user\n    redirect_to login_path unless current_user\n  end", ["P", "P"]],
  ];
  for (const [body, want] of cases) {
    assert.deepEqual(marks({ ...base, "app/controllers/notes_controller.rb": ctrl("NotesController", `${body}\n${actions("index", "show")}`) }), want, body);
  }
});

test("rails: an action that begins with Pundit's authorize is not checked; one that answers every request with an error is left out", () => {
  const { routes, unread } = judged({
    "config/routes.rb": draw("  resources :notes, only: [:index, :show, :destroy]"),
    "app/controllers/application_controller.rb": APP,
    "app/controllers/notes_controller.rb": ctrl(
      "NotesController",
      "  def index\n    authorize :note, :index?\n    @notes = Note.all\n  end\n\n  def show\n    render plain: 'gone', status: :gone\n  end\n\n  def destroy\n    raise ActionController::RoutingError, 'no'\n  end"
    ),
  });
  assert.deepEqual(routes, []);
  assert.deepEqual(unread, ["GET /notes (config/routes.rb:2, notes#index): the action begins with `authorize`, and whether its policy refuses a caller who is not signed in is not read here"]);
});

test("rails: a Sinatra before filter in the same project protects no Rails route", () => {
  const { routes } = judged({
    "config/routes.rb": draw("  resources :notes, only: :index"),
    "app/controllers/application_controller.rb": APP,
    "app/controllers/notes_controller.rb": ctrl("NotesController", actions("index")),
    "lib/side.rb": "before do\n  halt 401 unless authenticate(request)\nend\n\nget '/side' do\n  'x'\nend\n",
  });
  assert.deepEqual(routes, ["O GET /notes notes#index", "P GET /side"]);
});

// --- the report -----------------------------------------------------------------------------------

test("rails: open routes block with their action named and the Rails fix; unresolved ones are a not-checked advisory", () => {
  const files = {
    ...DEVISE_APP,
    "app/controllers/notes_controller.rb": ctrl("NotesController", `  skip_before_action :authenticate_user!, only: :index\n${actions("index", "show")}`),
  };
  const { failures, advisories } = run(files, authenticationFailures);
  const open = failures.find((f) => /accept requests from anyone/.test(f));
  assert.match(open, /^authentication: 1 of 2 endpoint\(s\) accept requests from anyone who can reach the service — GET \/notes \(config\/routes\.rb:3, notes#index\)\./);
  assert.match(open, /Devise's `before_action :authenticate_user!`.*no `skip_before_action` taking it away for the route's action/);
  assert.equal(advisories.length, 1, advisories.join("\n"));
  assert.match(
    advisories[0],
    /^authentication: Rails routing is not read for 1 route\(s\) or route declaration\(s\), so they were not checked — \(config\/routes\.rb:2\): the routes Devise generates for :users .*a person has to judge them\.$/
  );
});

test("rails: a project whose only routes are unresolved gets the specific advisory, not the general no-routes one", () => {
  const { failures, advisories } = run(
    { "config/routes.rb": draw("  resources :reports, only: :index"), "app/controllers/admin_controller.rb": ctrl("AdminController", "  before_action :authenticate_user!") },
    authenticationFailures
  );
  assert.deepEqual(failures, []);
  assert.equal(advisories.length, 1, advisories.join("\n"));
  assert.match(advisories[0], /^authentication: Rails routing is not read for 1 route\(s\).*GET \/reports \(config\/routes\.rb:2, reports#index\): no app\/controllers\/reports_controller\.rb declaring its controller in the app this routes file belongs to/);
});

test("rails: a large routes file and controller tree are read in one pass", () => {
  const n = 1500;
  const files = {
    "config/routes.rb": draw("  devise_for :users\n" + Array.from({ length: n }, (_, i) => `  resources :things${i}, only: [:index, :show] do\n    member do\n      post :touch\n    end\n  end`).join("\n")),
    "app/controllers/application_controller.rb": ctrl("ApplicationController", "  before_action :authenticate_user!", "ActionController::Base"),
  };
  for (let i = 0; i < 200; i++) files[`app/controllers/things${i}_controller.rb`] = ctrl(`Things${i}Controller`, actions("index", "show", "touch"));
  const t = Date.now();
  const { report } = judged(files);
  const ms = Date.now() - t;
  assert.equal(report.routes.length, 600);
  assert.equal(report.unread.length, (n - 200) * 3 + 1);
  assert.ok(ms < 8000, `${ms} ms`);
});

// --- what a guard is not, and actions Rails serves without a def the reader sees -------------------

const PLAIN = { "config/routes.rb": draw("  resources :notes, only: [:index, :show]"), "app/controllers/application_controller.rb": APP };

test("rails: a bang method that verifies something other than a credential is no guard, in a callback or atop an action", () => {
  const cases = [
    ["  before_action :load_order\n\n  def load_order\n    @order = Order.find(params[:id])\n    @order.verify_stock!(1)\n  end", ["O", "O"]],
    ["  before_action :check_token\n\n  def check_token\n    @user.verify_email!(params[:token])\n  end", ["O", "O"]],
    // A bare verify! counts under no name: what it verifies is not read.
    ["  before_action :load_payload\n\n  def load_payload\n    @jwt.verify!(keys)\n  end", ["O", "O"]],
    ["  before_action :verify_signature\n\n  def verify_signature\n    @jwt.verify!(keys)\n  end", ["O", "O"]],
    // After `return if <check>`, a refusal that is itself conditional refuses only some callers.
    ["  before_action :verify_signature\n\n  def verify_signature\n    return if current_user\n    head :unauthorized if request.post?\n  end", ["U", "U"]],
    // Rescued, a raising check refuses nobody.
    ["  before_action :verify_signature\n\n  def verify_signature\n    Webhook.verify_signature!(request.raw_post) rescue nil\n  end", ["O", "O"]],
  ];
  for (const [body, want] of cases) {
    assert.deepEqual(marks({ ...PLAIN, "app/controllers/notes_controller.rb": ctrl("NotesController", `${body}\n${actions("index", "show")}`) }), want, body);
  }
  const { report } = judged({
    ...PLAIN,
    "app/controllers/notes_controller.rb": ctrl("NotesController", "  def index\n    @user = User.find(params[:id])\n    @user.verify_email!(params[:token])\n    render plain: 'ok'\n  end"),
  });
  assert.deepEqual(report.routes.map((r) => [r.route, r.protectedBy || null, Boolean(r.inHandler)]), [["/notes", null, false]]);
  const signed = judged({
    ...PLAIN,
    "app/controllers/notes_controller.rb": ctrl("NotesController", "  def index\n    Hooks.verify_webhook_signature!(request.raw_post, request.headers['X-Sig'])\n    render plain: 'ok'\n  end"),
  });
  assert.deepEqual(signed.report.routes.map((r) => [r.route, Boolean(r.protectedBy), Boolean(r.inHandler)]), [["/notes", true, true]]);
});

test("rails: an action that refuses only under a condition serves its template otherwise, so it is a route", () => {
  for (const body of ["    head :forbidden if @note.private?", "    render json: { error: 'x' }, status: 404 if @note.nil?", "    raise ActiveRecord::RecordNotFound unless @note"]) {
    const { routes } = judged({ ...PLAIN, "app/controllers/notes_controller.rb": ctrl("NotesController", `${actions("index")}\n\n  def show\n${body}\n  end`) });
    assert.deepEqual(routes, ["O GET /notes notes#index", "O GET /notes/:id notes#show"], body);
  }
});

test("rails: a guard that refuses under a condition about the request, not the caller, is not checked", () => {
  const cases = [
    "  before_action :require_login\n\n  def require_login\n    redirect_to login_path unless request.get?\n  end",
    "  before_action :authenticate\n\n  def authenticate\n    return if request.get?\n    head :unauthorized\n  end",
    "  before_action :authenticate\n\n  def authenticate\n    request.format.json? || redirect_to(login_path)\n  end",
  ];
  for (const body of cases) {
    assert.deepEqual(marks({ ...PLAIN, "app/controllers/notes_controller.rb": ctrl("NotesController", `${body}\n${actions("index", "show")}`) }), ["U", "U"], body);
  }
});

test("rails: an alias of an action, a private method with a template, and a parent's template are served", () => {
  const { routes } = judged({
    "config/routes.rb": draw("  get 'list', to: 'notes#list'\n  get 'all', to: 'notes#all'\n  get 'secret', to: 'notes#secret'\n  get 'help', to: 'admin/pages#help'\n  get 'about', to: 'admin/pages#about'\n  get 'gone', to: 'notes#gone'"),
    "app/controllers/application_controller.rb": APP,
    "app/controllers/notes_controller.rb": ctrl("NotesController", `${actions("index")}\n  alias_method :list, :index\n  alias all index\n\n  private\n\n  def secret\n    Note.delete_all\n  end\n\n  def gone\n  end`),
    "app/views/notes/secret.html.erb": "secret\n",
    "app/controllers/admin/base_controller.rb": "module Admin\n  class BaseController < ApplicationController\n  end\nend\n",
    "app/controllers/admin/pages_controller.rb": "module Admin\n  class PagesController < BaseController\n  end\nend\n",
    "app/views/admin/base/help.html.erb": "help\n",
    "app/views/application/about.html.erb": "about\n",
  });
  assert.deepEqual(routes, ["O GET /list notes#list", "O GET /all notes#all", "O GET /secret notes#secret", "O GET /help admin/pages#help", "O GET /about admin/pages#about"]);
});

test("rails: an action that may come from a module outside the project is not checked, not dropped", () => {
  const { routes, unread } = judged({
    "config/routes.rb": draw("  get 'pages/:id', to: 'pages#show'"),
    "app/controllers/application_controller.rb": APP,
    "app/controllers/pages_controller.rb": ctrl("PagesController", "  include HighVoltage::StaticPage\n  include ActionController::MimeResponds"),
  });
  assert.deepEqual(routes, []);
  assert.deepEqual(unread, ["GET /pages/:id (config/routes.rb:2, pages#show): no method or template for the action in this project, and PagesController includes HighVoltage::StaticPage, which is not in this project and may define it"]);
});

test("rails: a skip this check cannot read leaves the guard not checked, not credited", () => {
  const cases = [
    ["  %i[index].each { |a| skip_before_action :authenticate_user!, only: a }", {}],
    ["  [:authenticate_user!].each do |cb|\n    skip_before_action cb, only: :index\n  end", {}],
    ["  send(:skip_before_action, :authenticate_user!, only: :index)", {}],
    ["  skip_before_action(*PUBLIC_CALLBACKS, only: :index)", {}],
    ["", { "config/initializers/public.rb": "Rails.application.config.to_prepare do\n  NotesController.skip_before_action :authenticate_user!, only: :index\nend\n" }],
    ["", { "config/initializers/public.rb": "Rails.application.config.to_prepare do\n  NotesController.class_eval { skip_before_action :authenticate_user! }\nend\n" }],
    ["", { "config/initializers/public.rb": "ActiveSupport.on_load(:action_controller_base) do\n  skip_before_action :authenticate_user!, only: :index\nend\n" }],
  ];
  for (const [line, extra] of cases) {
    const { routes, unread } = judged({ ...DEVISE_APP, ...extra, "app/controllers/notes_controller.rb": ctrl("NotesController", `${line}\n${actions("index", "show")}`) });
    assert.ok(!routes.includes("P GET /notes notes#index"), `${line || JSON.stringify(extra)}: ${routes}`);
    // A skip on the class from outside makes the whole class not checked, as any use of it there does.
    const why = extra["config/initializers/public.rb"]?.includes("NotesController.") ? /NotesController is used outside its own body at `NotesController\.\w+/ : /which this check does not read/;
    assert.ok(unread.some((u) => /^GET \/notes \(config\/routes\.rb:3, notes#index\): /.test(u) && why.test(u)), `${line || JSON.stringify(extra)}: ${unread.join("\n")}`);
  }
  // A skip of something else, written the same way, takes nothing away from the guard.
  const other = judged({ ...DEVISE_APP, "app/controllers/notes_controller.rb": ctrl("NotesController", `  send(:helper_method, :x)\n${actions("index")}`) });
  assert.deepEqual(other.routes, ["P GET /notes notes#index"]);
  // Another library's ApplicationController, changed from outside, is not the project's.
  const avo = judged({
    ...DEVISE_APP,
    "config/initializers/avo.rb": "Rails.configuration.to_prepare do\n  Avo::ApplicationController.include GitHubOAuthable\nend\n",
    "app/controllers/notes_controller.rb": ctrl("NotesController", actions("index")),
  });
  assert.deepEqual(avo.routes, ["P GET /notes notes#index"]);
});

test("rails: routes appended or prepended in an initializer are read", () => {
  const { routes } = judged({
    ...PLAIN,
    "config/initializers/extra_routes.rb": "Rails.application.routes.append do\n  get 'status', to: 'status#show'\nend\n",
    // An action with only a template: found in the app's views, not under config/.
    "app/controllers/status_controller.rb": ctrl("StatusController", ""),
    "app/views/status/show.html.erb": "ok\n",
    "app/controllers/notes_controller.rb": ctrl("NotesController", actions("index", "show")),
  });
  assert.deepEqual(routes.sort(), ["O GET /notes notes#index", "O GET /notes/:id notes#show", "O GET /status status#show"]);
});

// --- what a credential check is, read from its body ------------------------------------------------

test("rails: a callback named for verifying a token is judged by its body, not credited by its name", () => {
  const cases = [
    ["  before_action :verify_api_token!\n\n  def verify_api_token!(opts = {})\n    @x = 1\n  end", ["O", "O"]],
    ["  before_action :verify_api_token!\n\n  def verify_api_token!\n    raise 'x' if Rails.env.test?\n  end", ["U", "U"]],
    ["  before_action :verify_api_token!\n\n  def verify_api_token!\n    @post = Post.find_by!(id: params[:id])\n  end", ["O", "O"]],
    // A bare `verify!` says nothing about what it verifies, under any callback name.
    ["  before_action :verify_api_token!\n\n  def verify_api_token!\n    ApiToken.verify!(request.headers['X-Token'])\n  end", ["O", "O"]],
    // A rescue clause that answers nothing lets every request through.
    ["  before_action :verify_signature\n\n  def verify_signature\n    Hooks.verify_webhook_signature!(request.raw_post)\n  rescue Hooks::Error\n    logger.warn 'bad'\n  end", ["O", "O"]],
    ["  before_action :verify_signature\n\n  def verify_signature\n    Hooks.verify_webhook_signature!(request.raw_post)\n  rescue Hooks::Error\n    head :unauthorized\n  end", ["P", "P"]],
    // A rescue clause that calls a method answering 401 in every format refuses, when what raises is
    // a credential check: `verify_request_signature!`, not a project method's bare `verify!`.
    ["  before_action :require_authentication\n\n  def require_authentication\n    validate_signature!\n  rescue Error => e\n    authentication_error\n  end\n\n  def authentication_error\n    respond_to do |format|\n      format.json { head 401 }\n    end\n  end\n\n  def validate_signature!\n    Signer.verify_request_signature!(request.rack_request)\n  end", ["P", "P"]],
    ["  before_action :require_authentication\n\n  def require_authentication\n    validate_signature!\n  rescue Error => e\n    authentication_error\n  end\n\n  def authentication_error\n    respond_to do |format|\n      format.json { head 401 }\n    end\n  end\n\n  def validate_signature!\n    Linzer.verify!(request.rack_request)\n  end", ["U", "U"]],
    // A captcha proves a person, not who they are.
    ["  before_action :verify_captcha_token\n\n  def verify_captcha_token\n    head :forbidden unless valid_captcha_token?(params[:token])\n  end", ["U", "U"]],
    // The session, or anything the request says: anyone can say it.
    ["  before_action :require_login\n\n  def require_login\n    @user = User.find_by(id: session[:user_id] || params[:user_id])\n    redirect_to login_path unless @user\n  end", ["U", "U"]],
  ];
  for (const [body, want] of cases) {
    assert.deepEqual(marks({ ...PLAIN, "app/controllers/notes_controller.rb": ctrl("NotesController", `${body}\n${actions("index", "show")}`) }), want, body);
  }
});

test("rails: a long chain of calls in a callback is read in linear time", () => {
  const chain = `a${".b(1)".repeat(40)}`;
  const t = Date.now();
  const { routes } = judged({ ...PLAIN, "app/controllers/notes_controller.rb": ctrl("NotesController", `  before_action :verify_signature\n\n  def verify_signature\n    ${chain}\n  end\n${actions("index", "show")}`) });
  assert.ok(Date.now() - t < 2000, `${Date.now() - t} ms`);
  assert.deepEqual(routes.map((r) => r[0]), ["O", "O"]);
});

test("rails: an alias made public after it is an action", () => {
  const { routes } = judged({
    "config/routes.rb": draw("  get 'list', to: 'notes#list'"),
    "app/controllers/application_controller.rb": APP,
    "app/controllers/notes_controller.rb": ctrl("NotesController", "  private\n\n  def secret\n    render plain: 'x'\n  end\n  alias_method :list, :secret\n  public :list"),
  });
  assert.deepEqual(routes, ["O GET /list notes#list"]);
});

test("rails: a class macro that skips in a way this check does not read leaves the guard not checked", () => {
  const macros = [
    "  def self.public_actions(*names)\n    names.each { |n| skip_before_action :authenticate_user!, only: n }\n  end",
    "  def self.without_guards(*callbacks, **opts)\n    skip_before_action(*callbacks, **opts)\n  end",
  ];
  const uses = ["  public_actions :index", "  without_guards :authenticate_user!, only: :index"];
  for (const [k, macro] of macros.entries()) {
    const { routes, unread } = judged({
      ...DEVISE_APP,
      "app/controllers/application_controller.rb": ctrl("ApplicationController", `  before_action :authenticate_user!\n\n${macro}`, "ActionController::Base"),
      "app/controllers/notes_controller.rb": ctrl("NotesController", `${uses[k]}\n${actions("index", "show")}`),
    });
    assert.ok(!routes.includes("P GET /notes notes#index"), `${macro}: ${routes}`);
    assert.ok(unread.some((u) => /notes#index\): .*which this check does not read/.test(u)), `${macro}: ${unread.join("\n")}`);
  }
});

test("rails: a skip from outside a class, on a receiver that is not its name, leaves every guard not checked", () => {
  const outside = [
    "Rails.application.config.to_prepare do\n  [NotesController].each { |c| c.skip_before_action :authenticate_user! }\nend\n",
    "Rails.application.config.to_prepare do\n  'NotesController'.constantize.skip_before_action :authenticate_user!\nend\n",
    "Rails.application.config.to_prepare do\n  Object.const_get('NotesController').send(:skip_before_action, :authenticate_user!)\nend\n",
    // An on_load block reaches every controller, after a class_eval of another class or not.
    "PagesController.class_eval do\n  helper_method :x\nend\n\nActiveSupport.on_load(:action_controller) do\n  skip_before_action :authenticate_user!\nend\n",
  ];
  for (const text of outside) {
    const { routes } = judged({ ...DEVISE_APP, "config/initializers/open.rb": text, "app/controllers/notes_controller.rb": ctrl("NotesController", actions("index")) });
    assert.deepEqual(routes, [], text);
  }
  // A skip in a class body is that class's own, read where it is.
  const own = judged({
    ...DEVISE_APP,
    "app/controllers/notes_controller.rb": ctrl("NotesController", actions("index")),
    "app/controllers/pages_controller.rb": ctrl("PagesController", `  skip_before_action :authenticate_user!\n${actions("index")}`),
  });
  assert.deepEqual(own.routes, ["P GET /notes notes#index"]);
});

// --- options and text this check cannot see ----------------------------------------------------------

test("rails: a guard whose only:/except: comes in a splat is not credited for every action", () => {
  for (const line of ["  GUARD = { only: :index }.freeze\n  before_action :authenticate_user!, **GUARD", "  before_action :authenticate_user!, *GUARD_ARGS", "  GUARD = { only: :index }.freeze\n  http_basic_authenticate_with name: 'a', password: ENV['P'], **GUARD"]) {
    const { routes, unread } = judged({ ...DEVISE_APP, "app/controllers/application_controller.rb": APP, "app/controllers/notes_controller.rb": ctrl("NotesController", `${line}\n${actions("index", "show")}`) });
    assert.ok(!routes.some((r) => r.startsWith("P")), `${line}: ${routes}`);
    assert.ok(unread.some((u) => /notes#show\): .*an `only:`\/`except:` this check does not read/.test(u)), `${line}: ${unread.join("\n")}`);
  }
});

test("rails: text after __END__ and inside =begin/=end is not code", () => {
  const after = judged({
    ...DEVISE_APP,
    "app/controllers/application_controller.rb": APP,
    "app/controllers/notes_controller.rb": `class NotesController < ApplicationController\n${actions("index")}\nend\n__END__\nclass NotesController < ApplicationController\n  before_action :authenticate_user!\nend\n`,
  });
  assert.deepEqual(after.routes, ["O GET /notes notes#index"]);
  const block = judged({
    ...DEVISE_APP,
    "app/controllers/notes_controller.rb": `class NotesController < ApplicationController\n=begin\nWe don't guard index yet.\n=end\n  skip_before_action :authenticate_user!, only: :index\n${actions("index", "show")}\nend\n`,
  });
  assert.deepEqual(block.routes, ["O GET /notes notes#index", "P GET /notes/:id notes#show"]);
  const commented = judged({
    ...DEVISE_APP,
    "app/controllers/application_controller.rb": APP,
    "app/controllers/notes_controller.rb": `class NotesController < ApplicationController\n=begin\n  before_action :authenticate_user!\n=end\n${actions("index")}\nend\n`,
  });
  assert.deepEqual(commented.routes, ["O GET /notes notes#index"]);
});

test("rails: a routes file with a string that never closes says what was not read", () => {
  const { unread } = judged({ "config/routes.rb": "Rails.application.routes.draw do\n  get 'a', to: \"a#b\n  resources :notes\nend\n" });
  assert.ok(unread.some((u) => /\(config\/routes\.rb:2\): a string or literal that does not close/.test(u)), unread.join("\n"));
});

test("rails: a controller with a string that never closes is not read past it, and says so", () => {
  const { routes, unread } = judged({
    ...DEVISE_APP,
    "app/controllers/application_controller.rb": APP,
    "app/controllers/notes_controller.rb": `class NotesController < ApplicationController\n  X = "open\n  before_action :authenticate_user!\n${actions("index")}\nend\n`,
  });
  assert.deepEqual(routes, []);
  assert.ok(unread.some((u) => /notes#index\): .*a string or literal that does not close/.test(u)), unread.join("\n"));
});

// --- what other code may do to a controller ---------------------------------------------------------

test("rails: a controller whose constant is used outside its own body is not checked, and nor are its subclasses", () => {
  const app = {
    ...DEVISE_APP,
    "config/routes.rb": draw("  devise_for :users\n  resources :notes, only: :index\n  resources :pages, only: :index"),
    "app/controllers/notes_controller.rb": ctrl("NotesController", actions("index")),
    "app/controllers/pages_controller.rb": ctrl("PagesController", actions("index"), "NotesController"),
  };
  const outside = [
    ["config/initializers/x.rb", "X = NotesController\nX.skip_before_action :authenticate_user!\n"],
    ["config/initializers/x.rb", "[NotesController].each { |c| c.skip_before_action :authenticate_user! }\n"],
    ["config/initializers/x.rb", "klass = NotesController\n"],
    ["lib/patch.rb", "NotesController.alias_method :index, :show\n"],
    ["lib/patch.rb", "NotesController.define_method(:index) { render plain: 'x' }\n"],
    ["lib/patch.rb", "NotesController.instance_variable_set(:@x, 1)\n"],
    ["lib/patch.rb", "module Patch\n  def self.apply = ::NotesController.prepend(self)\nend\n"],
    // A constant inside it is a use of it too.
    ["lib/limits.rb", "class Limits\n  MAX = NotesController::PER_PAGE\nend\n"],
    // In its own file, but outside its body.
    ["app/controllers/notes_controller.rb", `${ctrl("NotesController", actions("index"))}NotesController.skip_before_action :authenticate_user!\n`],
  ];
  for (const [rel, text] of outside) {
    const { routes, unread } = judged({ ...app, [rel]: text });
    assert.deepEqual(routes, [], text);
    for (const path of ["notes", "pages"]) {
      assert.ok(unread.some((u) => new RegExp(`^GET /${path} .*NotesController is used outside its own body at .*by code that may change it, so what runs before its actions is not known here$`).test(u)), `${text}\n${unread.join("\n")}`);
    }
  }
  // Read-only class methods, a reopening, a subclass line, a comment and a test change nothing.
  const fine = [
    ["lib/mailer.rb", "class Mailer\n  def body = NotesController.renderer.render(plain: 'x')\nend\n"],
    ["lib/mailer.rb", "class Mailer\n  def path = NotesController.controller_path\n  def h = NotesController.helpers.number_to_currency(1)\nend\n"],
    ["app/controllers/notes_extra.rb", "class NotesController\n  def extra = 1\nend\n"],
    // Its own body may name it.
    ["app/controllers/notes_controller.rb", ctrl("NotesController", `  PER_PAGE = 10\n\n  def index\n    render plain: NotesController::PER_PAGE.to_s\n  end`)],
    ["lib/x.rb", "# NotesController.skip_before_action :authenticate_user! is how not to do it\nmodule X; end\n"],
    ["spec/controllers/notes_controller_spec.rb", "RSpec.describe NotesController do\n  before { NotesController.skip_before_action :authenticate_user! }\nend\n"],
    ["test/controllers/notes_controller_test.rb", "class NotesControllerTest < ActionDispatch::IntegrationTest\n  X = NotesController\nend\n"],
  ];
  for (const [rel, text] of fine) {
    const { routes } = judged({ ...app, [rel]: text });
    assert.deepEqual(routes, ["P GET /notes notes#index", "P GET /pages pages#index"], text);
  }
  // Used outside, the subclass alone: its parent is still checked.
  const sub = judged({ ...app, "lib/patch.rb": "PagesController.class_eval { skip_before_action :authenticate_user! }\n" });
  assert.deepEqual(sub.routes, ["P GET /notes notes#index"]);
});

test("rails: what reaches into the callback chain itself leaves every controller not checked", () => {
  const app = { ...DEVISE_APP, "app/controllers/notes_controller.rb": ctrl("NotesController", actions("index", "show")) };
  for (const text of [
    "module Opener\n  def self.call(c) = c._process_action_callbacks.clear\nend\n",
    "module Opener\n  def self.call(c) = c.send(\"__callbacks\")[:process_action].clear\nend\n",
    "module Opener\n  def self.call(c, name) = c.reset_callbacks(name)\nend\n",
    "module Opener\n  def self.call(c) = c.set_callback(:process_action, :before) { }\nend\n",
  ]) {
    const { routes, unread } = judged({ ...app, "lib/opener.rb": text });
    assert.deepEqual(routes, [], text);
    assert.ok(unread.some((u) => /^GET \/notes .*\(lib\/opener\.rb:2\) reaches into the callback chain, which may change any controller's/.test(u)), `${text}\n${unread.join("\n")}`);
  }
  const quiet = judged({ ...app, "lib/opener.rb": "# set_callback and reset_callbacks are not used here\nmodule Opener; end\n" });
  assert.ok(quiet.routes.includes("P GET /notes notes#index"));
  // The authentication check hands its files over with comments taken out; read directly, a
  // mention in a comment is still none, and one in a string is.
  const direct = (text) => {
    const files = { ...app, "lib/opener.rb": text };
    return railsRoutes(Object.values(files), Object.keys(files), "").map((r) => `${r.auth ? "P" : r.unresolved ? "U" : "O"} ${r.to}`);
  };
  assert.ok(direct("x = 1 # set_callback is not used here\nmodule Opener; end\n").includes("P notes#index"));
  assert.ok(direct("NAME = 'set_callback'\nmodule Opener; end\n").includes("U notes#index"));
  // A chain of the project's own, named by a literal symbol, is not the one run before an action.
  for (const text of [
    "class AddOwner < BaseAction\n  set_callback :handle, :before, :check\nend\n",
    "class AddOwner < BaseAction\n  reset_callbacks :handle\nend\n",
    "class AddOwner < BaseAction\n  set_callback(:handle, :after) { log }\nend\n",
  ]) {
    assert.ok(judged({ ...app, "app/avo/add_owner.rb": text }).routes.includes("P GET /notes notes#index"), text);
  }
  for (const text of [
    "class AddOwner < BaseAction\n  reset_callbacks :process_action\nend\n",
    "class AddOwner < BaseAction\n  set_callback \"handle\", :before, :check\nend\n",
    "class AddOwner < BaseAction\n  set_callback CHAIN, :before, :check\nend\n",
    "class AddOwner < BaseAction\n  set_callback :handle, :before, :check\n  _process_action_callbacks.clear\nend\n",
  ]) {
    const { routes, unread } = judged({ ...app, "app/avo/add_owner.rb": text });
    assert.deepEqual(routes, [], text);
    assert.ok(unread.some((u) => /reaches into the callback chain/.test(u)), text);
  }
});

test("rails: a controller looked up by name is used outside its body; a class changed after a lookup by an unwritten name may be any controller", () => {
  const app = { ...DEVISE_APP, "app/controllers/notes_controller.rb": ctrl("NotesController", actions("index", "show")) };
  const run = (text) => judged({ ...app, "config/initializers/patch.rb": text });
  // A name written out: the controller it names, and its subclasses.
  for (const text of [
    "Object.const_get(:ApplicationController).define_method(:authenticate_user!) { }\n",
    "Object.const_get('ApplicationController').class_eval do\n  def authenticate_user!; end\nend\n",
    "\"ApplicationController\".constantize.class_eval do\n  def authenticate_user!; end\nend\n",
    "'::ApplicationController'.safe_constantize\n",
    "Kernel.const_get(\"ApplicationController\")\n",
  ]) {
    const { routes, unread } = run(text);
    assert.deepEqual(routes, [], text);
    assert.ok(unread.some((u) => /ApplicationController is used outside its own body at .*config\/initializers\/patch\.rb:1/.test(u)), `${text}\n${unread.join("\n")}`);
  }
  assert.ok(run("Object.const_get(:NotesController)\n").unread.some((u) => /NotesController is used outside its own body/.test(u)));
  // A name not written out, and the class changed: any controller.
  for (const text of [
    "Object.const_get(ENV['K']).define_method(:authenticate_user!) { }\n",
    "klass = ENV['K'].constantize\nklass.class_eval do\n  def authenticate_user!; end\nend\n",
    "ENV['K'].constantize.send(:define_method, :authenticate_user!) { }\n",
    "name.safe_constantize.tap { |c| c.skip_before_action :authenticate_user! }\n",
  ]) {
    const { routes, unread } = run(text);
    assert.deepEqual(routes, [], text);
    assert.ok(unread.some((u) => /changes a class it looks up by a name this check does not read, which may be any controller/.test(u)), `${text}\n${unread.join("\n")}`);
  }
  // Read, not changed: a record found, an object made, a value compared; and mentions that are no call.
  for (const text of [
    "record = model_name.constantize.find_by(id: 1)\n",
    "klass = kind.constantize\nklass.new.save\n",
    "Object.const_get(name).to_s == 'x'\n",
    "# Object.const_get(:ApplicationController).class_eval\n",
    "MSG = \"use ApplicationController.constantize\"\n",
    "MSG = \"Object.const_get(:ApplicationController)\"\n",
    "MSG = \"'ApplicationController'.constantize\"\n",
  ]) {
    assert.ok(run(text).routes.includes("P GET /notes notes#index"), text);
  }
});

test("rails: a skip outside every class body, on a receiver that names no class, may reach every controller", () => {
  const app = { ...DEVISE_APP, "app/controllers/notes_controller.rb": ctrl("NotesController", actions("index", "show")) };
  const { routes, unread } = judged({ ...app, "config/initializers/open.rb": "ObjectSpace.each_object(Class).each { |k| k.skip_before_action :authenticate_user! if k < ActionController::Base }\n" });
  assert.deepEqual(routes, []);
  assert.ok(unread.some((u) => /^GET \/notes .*may be taken away by .*\(config\/initializers\/open\.rb:1\), which this check does not read/.test(u)), unread.join("\n"));
});

// --- a guard is credited by its structure, not its name -----------------------------------------------

test("rails: a project callback earns nothing by its name; its refusal must be guarded by a sign-in or credential check", () => {
  const cases = [
    // Named for authenticating, refusing on something that is not the caller.
    ["  before_action :authenticate\n\n  def authenticate\n    head :unauthorized unless verified_request?\n  end", ["U", "U"]],
    ["  before_action :verify_csrf_token!\n\n  def verify_csrf_token!\n    head :forbidden unless form_authenticity_token_valid?\n  end", ["U", "U"]],
    ["  before_action :require_login\n\n  def require_login\n    redirect_to login_path unless human?\n  end", ["U", "U"]],
    ["  before_action :authenticate\n\n  def authenticate\n    turnstile_ok? || head(:forbidden)\n  end", ["U", "U"]],
    ["  before_action :check_access\n\n  def check_access\n    return if request.get?\n    head :forbidden\n  end", ["U", "U"]],
    // The same refusals guarded by the caller, under names that say nothing.
    ["  before_action :prepare\n\n  def prepare\n    redirect_to login_path unless current_user\n  end", ["P", "P"]],
    ["  before_action :prepare\n\n  def prepare\n    current_user || redirect_to(login_path)\n  end", ["P", "P"]],
    ["  before_action :prepare\n\n  def prepare\n    return if current_user\n    redirect_to login_path\n  end", ["P", "P"]],
    // The other way round it turns away the signed-in caller and lets everyone else through.
    ["  before_action :prepare\n\n  def prepare\n    return unless current_user\n    redirect_to login_path\n  end", ["O", "O"]],
    ["  before_action :prepare\n\n  def prepare\n    head :unauthorized unless session[:user_id]\n  end", ["P", "P"]],
  ];
  for (const [body, want] of cases) {
    assert.deepEqual(marks({ ...PLAIN, "app/controllers/notes_controller.rb": ctrl("NotesController", `${body}\n${actions("index", "show")}`) }), want, body);
  }
});

test("rails: a callback that refuses under a condition not proven about the caller says what the condition rests on", () => {
  const reason = (body) => judged({ ...PLAIN, "app/controllers/notes_controller.rb": ctrl("NotesController", `${body}\n${actions("index")}`) }).unread.join("\n");
  assert.match(
    reason("  before_action :authenticated\n\n  def authenticated\n    redirect_to root_path unless current_user\n  end\n\n  def current_user\n    User.find_by(auth_token: cookies[:auth_token].to_s) || User.find_by(id: session[:user_id].to_s)\n  end"),
    /^GET \/notes \(config\/routes\.rb:\d+, notes#index\): `authenticated` in NotesController refuses, but on a condition that rests on `cookies\[:auth_token\]`, request input that is not a credential$/
  );
  assert.match(reason("  before_action :check\n\n  def check\n    return if beta?\n    head :forbidden\n  end"), /`check` in NotesController refuses only under a condition this check cannot prove is about the caller$/);
  // What the condition rests on is named, not other input the callback reads.
  assert.match(reason("  before_action :check\n\n  def check\n    @note = Note.find(params[:id])\n    head :forbidden unless @note.open?\n  end"), /`check` in NotesController refuses, but on a condition that rests on `params\[:id\]`/);
  assert.match(reason("  before_action :check\n\n  def check\n    @note = Note.find(params[:id])\n    head :forbidden unless beta?\n  end"), /`check` in NotesController refuses only under a condition/);
  assert.match(reason("  before_action :check\n\n  def check\n    head :forbidden unless Confirmation.find_by(token: params.expect(:token))\n  end"), /rests on `params\.expect\(:token\)`, request input/);
  // A callback with no refusal in it is open; one that refuses every time is left to how it is added.
  assert.deepEqual(marks({ ...PLAIN, "app/controllers/notes_controller.rb": ctrl("NotesController", `  before_action :load\n\n  def load\n    @note = Note.find_by(id: params[:id])\n  end\n${actions("index", "show")}`) }), ["O", "O"]);
  assert.deepEqual(marks({ ...PLAIN, "app/controllers/notes_controller.rb": ctrl("NotesController", `  before_action :check, if: :closed?\n\n  def check\n    head :forbidden unless beta?\n  end\n${actions("index", "show")}`) }), ["U", "U"]);
});

test("rails: open is kept for a callback that refuses no unknown caller: a lookup's 404, or a refusal of the identified caller only", () => {
  const m = (body) => marks({ ...PLAIN, "app/controllers/notes_controller.rb": ctrl("NotesController", `${body}\n${actions("index", "show")}`) });
  // An answer that there is no such thing is not a refusal of access.
  assert.deepEqual(m("  before_action :find_note\n\n  def find_note\n    @note = Note.find_by(slug: params[:id])\n    return if @note\n    render plain: 'missing', status: :not_found\n  end"), ["O", "O"]);
  assert.deepEqual(m("  before_action :find_note\n\n  def find_note\n    raise ActiveRecord::RecordNotFound unless Note.exists?(params[:id])\n  end"), ["O", "O"]);
  assert.deepEqual(m("  before_action :closing\n\n  def closing\n    return unless closing_down?\n    render 'errors/gone', status: 410\n  end"), ["O", "O"]);
  assert.deepEqual(m("  before_action :find_note\n\n  def find_note\n    raise ActionController::RoutingError, 'no' unless PAGES.include?(params[:id])\n  end"), ["O", "O"]);
  // A raise of anything else, a 403 or a redirect, is.
  assert.deepEqual(m("  before_action :find_note\n\n  def find_note\n    raise NotPermittedError unless Note.find(params[:id]).public?\n  end"), ["U", "U"]);
  assert.deepEqual(m("  before_action :find_note\n\n  def find_note\n    head :forbidden unless Note.find(params[:id]).public?\n  end"), ["U", "U"]);
  // Refusing only a caller it identified, however it identified them, lets an unknown caller in.
  assert.deepEqual(
    m("  before_action :has_info\n\n  def has_info\n    redirect = false\n    if current_user\n      redirect = true unless current_user.profile\n    end\n    redirect_to home_path if redirect\n  end\n\n  def current_user\n    User.find_by(auth_token: cookies[:auth_token].to_s)\n  end"),
    ["O", "O"]
  );
  assert.deepEqual(m("  before_action :redirect_to_root, if: :signed_in?\n\n  def redirect_to_root\n    redirect_to root_path\n  end\n\n  def signed_in?\n    session[:user_id].present?\n  end"), ["O", "O"]);
  // Added only for a signed-in caller, a callback that refuses some of them never refuses an unknown one.
  assert.deepEqual(m("  before_action :require_functional!, if: :user_signed_in?\n\n  def require_functional!\n    return if current_user.functional?\n    redirect_to setup_path\n  end\n\n  def user_signed_in?\n    current_user.present?\n  end"), ["O", "O"]);
  assert.deepEqual(m("  before_action :check_beta, if: :user_signed_in?\n\n  def check_beta\n    return if beta?\n    redirect_to setup_path\n  end\n\n  def user_signed_in?\n    current_user.present?\n  end"), ["O", "O"]);
  assert.deepEqual(m("  before_action :check_beta, unless: :user_signed_in?\n\n  def check_beta\n    return if beta?\n    redirect_to setup_path\n  end\n\n  def user_signed_in?\n    current_user.present?\n  end"), ["U", "U"]);
  assert.deepEqual(m("  before_action :check_beta, if: :user_signed_in?\n  skip_before_action :check_beta, only: :show, unless: :beta?\n\n  def check_beta\n    return if beta?\n    redirect_to setup_path\n  end\n\n  def user_signed_in?\n    current_user.present?\n  end"), ["O", "O"]);
  assert.deepEqual(m("  before_action :require_functional!, if: :user_signed_in?\n  skip_before_action :require_functional!, only: :show, unless: :beta?\n\n  def require_functional!\n    return if current_user.functional?\n    redirect_to setup_path\n  end\n\n  def user_signed_in?\n    current_user.present?\n  end"), ["O", "O"]);
  // A callback under a condition that refuses with a 404 says there is no such thing.
  assert.deepEqual(m("  before_action :not_found, unless: :listed?\n\n  def not_found\n    head :not_found\n  end"), ["O", "O"]);
  assert.deepEqual(m("  before_action :forbidden, unless: :listed?\n\n  def forbidden\n    head :forbidden\n  end"), ["U", "U"]);
  assert.deepEqual(m("  before_action :require_functional!, if: :beta?\n\n  def require_functional!\n    return if current_user.functional?\n    redirect_to setup_path\n  end"), ["U", "U"]);
});

test("rails: what a condition rests on is read to a limit, and a condition read to the limit is not proven", () => {
  const m = (body) => marks({ ...PLAIN, "app/controllers/notes_controller.rb": ctrl("NotesController", `${body}\n${actions("index", "show")}`) });
  const helpers = (n, last) => Array.from({ length: n }, (_, i) => `  def h${i}\n    ${i === n - 1 ? last : `h${i + 1}`}\n  end`).join("\n\n");
  const guard = "  before_action :prepare\n\n  def prepare\n    redirect_to login_path unless current_user\n  end\n\n  def current_user\n    h0\n  end\n\n";
  // Two helpers down, the session: read to the end and credited; the parameter is found.
  assert.deepEqual(m(guard + helpers(2, "User.find_by(id: session[:uid])")), ["P", "P"]);
  assert.deepEqual(m(guard + helpers(2, "User.find_by(id: params[:uid])")), ["U", "U"]);
  // Six helpers down: past the limit, not proven, whatever is at the end.
  assert.deepEqual(m(guard + helpers(6, "User.find_by(id: params[:uid])")), ["U", "U"]);
  assert.deepEqual(m(guard + helpers(6, "User.find_by(id: session[:uid])")), ["U", "U"]);
  // More project methods than it reads, or more text: not proven.
  const many = (n) => `  before_action :prepare\n\n  def prepare\n    redirect_to login_path unless current_user && ${Array.from({ length: n }, (_, i) => `h${i}`).join(" && ")}\n  end\n\n${Array.from({ length: n }, (_, i) => `  def h${i}\n    session[:k${i}]\n  end`).join("\n\n")}`;
  assert.deepEqual(m(many(16)), ["P", "P"]);
  assert.deepEqual(m(many(17)), ["U", "U"]);
  const big = (n) => `  before_action :load_user\n  before_action :prepare\n\n  def load_user\n${Array.from({ length: n }, () => `    @current_user ||= User.find_by(id: session[:uid], note: "${"k".repeat(950)}")`).join("\n")}\n  end\n\n  def prepare\n    redirect_to login_path unless @current_user\n  end`;
  assert.deepEqual(m(big(80)), ["P", "P"]);
  assert.deepEqual(m(big(250)), ["U", "U"]);
  // An instance variable another callback fills is read through that assignment.
  const ivar = (from) => `  before_action :load_user\n  before_action :prepare\n\n  def load_user\n    @current_user = User.find_by(id: ${from})\n  end\n\n  def prepare\n    redirect_to login_path unless @current_user\n  end`;
  assert.deepEqual(m(ivar("params[:uid]")), ["U", "U"]);
  assert.deepEqual(m(ivar("session[:uid]")), ["P", "P"]);
});

test("rails: a route is judged by a controller in its own app only, not another app's of the same name", () => {
  const files = {
    "config/routes.rb": draw("  resources :posts, only: [:index]"),
    "app/controllers/application_controller.rb": APP,
    "lib/posts_controller.rb": ctrl("PostsController", actions("index")),
    "config/initializers/posts.rb": "require Rails.root.join('lib/posts_controller')\n",
    "engines/admin/config/routes.rb": "Admin::Engine.routes.draw do\n  resources :posts, only: [:index]\nend\n",
    "engines/admin/app/controllers/posts_controller.rb": "class PostsController < ActionController::Base\n  before_action :authenticate\n\n  def authenticate\n    redirect_to '/login' unless session[:user_id]\n  end\n\n  def index\n    render plain: 'x'\n  end\nend\n",
  };
  const { routes, unread } = judged(files);
  assert.ok(unread.some((u) => /^GET \/posts \(config\/routes\.rb:2, posts#index\): no app\/controllers\/posts_controller\.rb declaring its controller in the app this routes file belongs to$/.test(u)), unread.join("\n"));
  assert.ok(!routes.some((r) => /config\/routes\.rb/.test(r) && r.startsWith("P")), routes.join("\n"));
  // The engine's own route is judged by the engine's controller.
  const direct = railsRoutes(Object.values(files), Object.keys(files), "").map((r) => `${r.rel} ${r.auth ? "P" : r.unresolved ? "U" : "O"}`);
  assert.deepEqual(direct, ["config/routes.rb U", "engines/admin/config/routes.rb P"]);
  const none = { ...files };
  delete none["lib/posts_controller.rb"];
  assert.ok(judged(none).unread.some((u) => /^GET \/posts \(config\/routes\.rb:2, posts#index\): no app\/controllers\/posts_controller\.rb/.test(u)));
});

test("rails: an instance variable set by name, in a lambda callback, or through several targets is read, or not proven", () => {
  const m = (body) => marks({ ...PLAIN, "app/controllers/notes_controller.rb": ctrl("NotesController", `${body}\n${actions("index", "show")}`) });
  const guard = "  before_action :prepare\n\n  def prepare\n    redirect_to login_path unless @current_user\n  end";
  const reader = "  before_action :prepare\n  attr_reader :current_user\n\n  def prepare\n    redirect_to login_path unless current_user\n  end";
  for (const [fill, want] of [
    ["  before_action :load\n\n  def load\n    instance_variable_set(:@current_user, User.find_by(id: params[:uid]))\n  end", "U"],
    ["  before_action :load\n\n  def load\n    instance_variable_set(:@current_user, User.find_by(id: session[:uid]))\n  end", "U"],
    ["  before_action :load\n\n  def load\n    instance_variable_set(\"@#{KEY}\", User.find_by(id: session[:uid]))\n  end", "U"],
    ["  before_action :load\n\n  def load\n    instance_variable_get(:@current_user)\n  end", "U"],
    ["  before_action -> { @current_user = User.find_by(id: params[:uid]) }", "U"],
    ["  before_action -> { @current_user = User.find_by(id: session[:uid]) }", "P"],
    ["  before_action do\n    @current_user = User.find_by(id: params[:uid])\n  end", "U"],
    ["  before_action :load\n\n  def load\n    @other, @current_user = nil, User.find_by(id: params[:uid])\n  end", "U"],
    ["  before_action :load\n\n  def load\n    @current_user = User.find_by(id: session[:uid])\n  end", "P"],
  ]) {
    assert.deepEqual(m(`${fill}\n${guard}`), [want, want], fill);
  }
  // An attribute reader reads its variable, and `self.x =` writes it.
  assert.deepEqual(m(`  before_action :load\n  attr_writer :current_user\n\n  def load\n    self.current_user = User.find_by(id: params[:uid])\n  end\n${reader}`), ["U", "U"]);
  assert.deepEqual(m(`  before_action :load\n  attr_writer :current_user\n\n  def load\n    self.current_user = User.find_by(id: session[:uid])\n  end\n${reader}`), ["P", "P"]);
});

test("rails: request input is every read through request, params or cookies but the credentials", () => {
  const m = (cond) => marks({ ...PLAIN, "app/controllers/notes_controller.rb": ctrl("NotesController", `  before_action :require_login\n\n  def require_login\n    @current_user = User.find_by(id: ${cond})\n    redirect_to login_path unless @current_user\n  end\n${actions("index", "show")}`) });
  for (const input of ['JSON.parse(request.raw_post)["uid"]', "request.body.read", "request.remote_ip", "request.env['HTTP_X_USER']", "request.env['rack.session']", "request.headers['X-User']", "request.headers.fetch('X-User')", "request.query_parameters[:uid]", "request.params[:uid]", "request.cookies[:uid]", "request", "params.dig(:user, :id)", "cookies[:uid]", "controller.params[:uid]", "request&.raw_post"]) {
    assert.deepEqual(m(input), ["U", "U"], input);
  }
  for (const credential of ["session[:uid]", "request.session[:uid]", "decode(request.authorization)", "decode(request.headers['Authorization'])", "decode(request.headers.fetch('Authorization'))", "decode(request.env['HTTP_AUTHORIZATION'])", "cookies.signed[:uid]", "request.cookie_jar.encrypted[:uid]", 'session[:uid] || "bad request"', 'session[:uid] || "see params"']) {
    assert.deepEqual(m(credential), ["P", "P"], credential);
  }
});

test("rails: a credential earns its credit when its value is checked, not when it is only present", () => {
  const m = (body) => marks({ ...PLAIN, "app/controllers/notes_controller.rb": ctrl("NotesController", `  before_action :require_key\n\n  def require_key\n${body}\n  end\n${actions("index", "show")}`) });
  for (const body of [
    "    head :unauthorized unless request.authorization",
    "    head :unauthorized unless request.headers['Authorization'].present?",
    "    head :unauthorized if request.headers['Authorization'].blank?",
    "    head :unauthorized if request.authorization.nil?",
    "    head :unauthorized unless cookies.signed[:token]",
    "    head :unauthorized if cookies.encrypted[:token].to_s.empty?",
    "    return if request.authorization\n    head :unauthorized",
    "    key = request.authorization\n    head :unauthorized unless key",
    "    key = request.headers['Authorization'] || ''\n    head :unauthorized if key.empty?",
    "    present = request.authorization.present?\n    head :unauthorized unless Gate.check(present)",
    "    key = request.authorization\n    head :unauthorized unless key.present?",
    "    key = request.authorization\n    head :unauthorized unless Gate.ok?(key.present?)",
    "    head :unauthorized unless Gate.ok?(request.headers['Authorization'].present?)",
    "    head :unauthorized unless (request.authorization)",
  ]) assert.deepEqual(m(body), ["U", "U"], body);
  // Read through a project method, a keyword ahead of the header is not a call handed it.
  assert.deepEqual(m("    head :unauthorized unless key_sent?\n  end\n\n  def key_sent?\n    true if request.authorization"), ["U", "U"]);
  for (const body of [
    "    head :unauthorized unless ApiKey.find_by(token: request.authorization)",
    "    head :unauthorized unless ApiKey.exists?(token: request.headers['Authorization'])",
    "    @key = ApiKey.find_by_digest(digest(request.headers.fetch('Authorization')))\n    head :unauthorized unless @key",
    "    head :unauthorized unless KEYS[request.authorization]",
    "    head :unauthorized unless Token.valid? cookies.signed[:token]",
    "    head :unauthorized unless decode(cookies.encrypted[:token], key)",
    "    head :unauthorized unless request.session[:user_id]",
    // Through a name given the header's value, then handed to a call.
    "    params_key = request.headers['Authorization'] || ''\n    hashed_key = Digest::SHA256.hexdigest(params_key)\n    @api_key = ApiKey.find_by_hashed_key(hashed_key)\n    return head(:unauthorized) unless @api_key",
    "    key = request.authorization\n    head :unauthorized unless ApiKey.exists?(token: key)",
    "    head :unauthorized unless ApiKey.check(:api, request.authorization)",
    "    head :unauthorized unless request.session[:sid]",
  ]) assert.deepEqual(m(body), ["P", "P"], body);
});

test("rails: request input is read through self. as well", () => {
  const m = (cond) => marks({ ...PLAIN, "app/controllers/notes_controller.rb": ctrl("NotesController", `  before_action :require_login\n\n  def require_login\n    @current_user = User.find_by(id: ${cond})\n    redirect_to login_path unless @current_user\n  end\n${actions("index", "show")}`) });
  for (const input of ['JSON.parse(self.request.raw_post)["uid"]', "self.params[:uid]", "self.cookies[:uid]", "self.request.headers['X-User']"]) assert.deepEqual(m(input), ["U", "U"], input);
  assert.deepEqual(m("self.session[:uid]"), ["P", "P"]);
  assert.deepEqual(m("self.cookies.signed[:uid]"), ["P", "P"]);
});

test("rails: a callback that hands the controller to other code may have any variable set", () => {
  const m = (load) => marks({ ...PLAIN, "app/controllers/notes_controller.rb": ctrl("NotesController", `  before_action :load_user\n  before_action :require_login\n\n  def load_user\n${load}\n  end\n\n  def require_login\n    redirect_to login_path unless @current_user\n  end\n${actions("index", "show")}`) });
  assert.deepEqual(m("    @current_user = User.find_by(id: session[:uid])"), ["P", "P"]);
  assert.deepEqual(m("    @current_user = User.find_by(id: session[:uid])\n    self.class.name\n    Rails.logger.info self.action_name"), ["P", "P"]);
  for (const load of [
    "    UserLoader.call(self)",
    "    UserLoader.call(:user, self)",
    "    UserLoader.new(self).run",
    "    UserLoader.call controller: self",
    "    Loader.run self",
    "    yield self",
    "    [self].each { |c| Loader.call(c) }",
  ]) assert.deepEqual(m(`    @current_user = User.find_by(id: session[:uid])\n${load}`), ["U", "U"], load);
  // A string or comment that says self is not a hand-off.
  assert.deepEqual(m('    @current_user = User.find_by(id: session[:uid])\n    Rails.logger.info "loaded self"'), ["P", "P"]);
});

test("rails: a session key is read through what the chain writes to it", () => {
  const m = (write) => marks({ ...PLAIN, "app/controllers/notes_controller.rb": ctrl("NotesController", `  before_action :remember\n  before_action :require_login\n\n  def remember\n${write}\n  end\n\n  def require_login\n    redirect_to login_path unless session[:user_id]\n  end\n${actions("index", "show")}`) });
  assert.deepEqual(m("    session[:return_to] = request.fullpath"), ["P", "P"]);
  assert.deepEqual(m("    session[:user_id] ||= User.first.id"), ["P", "P"]);
  for (const write of ["    session[:user_id] = params[:uid]", "    session['user_id'] ||= request.headers['X-User']", "    session[key] = params[:v]", "    session.update(user_id: params[:uid])"]) {
    assert.deepEqual(m(write), ["U", "U"], write);
  }
});

test("rails: a file that declares routes is read as Ruby too, for what it does to a controller", () => {
  const guarded = ctrl("PostsController", `  before_action :require_login\n\n  def require_login\n    redirect_to login_path unless current_user\n  end\n${actions("index")}`);
  const files = (more) => ({
    "config/routes.rb": draw("  get 'home', to: 'home#show'"),
    "app/controllers/application_controller.rb": APP,
    "app/controllers/posts_controller.rb": guarded,
    "config/initializers/extra.rb": `Rails.application.routes.append do\n  resources :posts, only: [:index]\nend\n${more}`,
  });
  const posts = (f) => railsRoutes(Object.values(f), Object.keys(f), "").filter((r) => r.route === "/posts").map((r) => (r.auth ? "P" : r.unresolved ? "U" : "O"));
  assert.deepEqual(posts(files("")), ["P"]);
  assert.deepEqual(posts(files("class PostsController\n  skip_before_action :require_login\nend\n")), ["O"]);
  for (const more of ["PostsController.class_eval { skip_before_action :require_login }\n", "Rails.application.config.to_prepare { PostsController.skip_before_action :require_login }\n"]) {
    assert.deepEqual(posts(files(more)), ["U"], more);
  }
});

test("rails: an around callback counts only when the action cannot run past its refusal", () => {
  const m = (body, add = "around_action :require_login") => marks({ ...PLAIN, "app/controllers/notes_controller.rb": ctrl("NotesController", `  ${add}\n\n  def require_login${body}\n  end\n${actions("index", "show")}`) });
  for (const body of [
    "\n    redirect_to '/login' unless current_user\n    yield",
    "(&block)\n    redirect_to '/login' unless current_user\n    block.call",
    "(&blk)\n    head :unauthorized unless current_user\n    blk.()",
    "\n    yield\n    redirect_to '/login' unless current_user",
    "\n    unless current_user\n      redirect_to '/login'\n    end\n    yield",
    "\n    Time.use_zone('UTC') { yield }\n    redirect_to '/login' unless current_user",
  ]) assert.deepEqual(m(body), ["U", "U"], body);
  for (const body of [
    "\n    if current_user\n      yield\n    else\n      redirect_to '/login'\n    end",
    "\n    unless current_user\n      redirect_to '/login'\n    else\n      yield\n    end",
    "\n    return redirect_to('/login') unless current_user\n    yield",
    "\n    head(:unauthorized) and return unless current_user\n    yield",
    "\n    raise ActionController::NotAuthorized unless current_user\n    yield",
    "\n    unless current_user\n      redirect_to '/login'\n      return\n    end\n    Time.use_zone('UTC') { yield }",
    "(&block)\n    return head(:unauthorized) unless current_user\n    block.call",
  ]) assert.deepEqual(m(body), ["P", "P"], body);
  // Refusing only the caller it identified, the guard is pointed the other way: open.
  assert.deepEqual(m("\n    if current_user\n      redirect_to '/login'\n    else\n      yield\n    end"), ["O", "O"]);
  // A block callback: any `x.call` in it may run the action.
  assert.deepEqual(marks({ ...PLAIN, "app/controllers/notes_controller.rb": ctrl("NotesController", `  around_action do |c, action|\n    redirect_to '/login' unless current_user\n    action.call\n  end\n${actions("index", "show")}`) }), ["U", "U"]);
  assert.deepEqual(marks({ ...PLAIN, "app/controllers/notes_controller.rb": ctrl("NotesController", `  around_action do |c, action|\n    next redirect_to('/login') unless current_user\n    action.call\n  end\n${actions("index", "show")}`) }), ["U", "U"]);
  // Under a condition of its own, an around callback is held to the same.
  assert.deepEqual(m("\n    redirect_to '/login'\n    yield", "around_action :require_login, unless: :user_signed_in?"), ["U", "U"]);
  assert.deepEqual(m("\n    redirect_to '/login'", "around_action :require_login, unless: :user_signed_in?"), ["P", "P"]);
  // A before_action is not held to it: Rails halts the chain once it has redirected.
  assert.deepEqual(m("\n    redirect_to '/login' unless current_user", "before_action :require_login"), ["P", "P"]);
});

test("rails: what an around callback runs is read statement by statement", () => {
  const def = (body, sig = "") => `def guard${sig}\n${body}\nend`;
  assert.equal(aroundHoldsBack(def("  redirect_to '/l' unless current_user")), true);
  assert.equal(aroundHoldsBack(def("  yield\n  return redirect_to('/l') unless current_user")), false);
  assert.equal(aroundHoldsBack(def("  log\n  return redirect_to('/l') unless current_user\n  yield")), true);
  assert.equal(aroundHoldsBack(def("  if current_user\n    yield\n  else\n    redirect_to '/l'\n  end")), true);
  assert.equal(aroundHoldsBack(def("  if current_user\n    yield\n    redirect_to '/x'\n  else\n    redirect_to '/l'\n  end")), false);
  assert.equal(aroundHoldsBack(def("  if current_user\n    yield\n  else\n    redirect_to '/l'\n    yield\n  end")), false);
  assert.equal(aroundHoldsBack(def("  if current_user\n    yield\n  else\n    log\n  end")), false);
  assert.equal(aroundHoldsBack(def("  if current_user\n    yield\n    redirect_to '/l' if late?\n  end")), false);
  assert.equal(aroundHoldsBack(def("  if current_user\n    yield\n  elsif admin?\n    yield\n  else\n    redirect_to '/l'\n  end")), false);
  assert.equal(aroundHoldsBack(def("  redirect_to '/l' unless current_user\n  if current_user\n    yield\n  else\n    redirect_to '/l'\n  end")), false);
  assert.equal(aroundHoldsBack(def("  case x\n  when 1 then yield\n  else redirect_to '/l'\n  end")), false);
});

test("rails: a callback object runs code not read here, so no instance variable a guard reads is proven", () => {
  const m = (callbacks) => marks({ ...PLAIN, "app/controllers/notes_controller.rb": ctrl("NotesController", `${callbacks}\n  before_action :require_login\n\n  def require_login\n    redirect_to login_path unless @current_user\n  end\n\n  def load\n    @current_user = User.find_by(id: session[:uid])\n  end\n${actions("index", "show")}`) });
  assert.deepEqual(m("  before_action :load"), ["P", "P"]);
  assert.deepEqual(m("  before_action :load, -> { @x = 1 }"), ["P", "P"]);
  for (const object of ["  before_action :load, UserLoader", "  before_action UserLoader", "  before_action UserLoader.new(:x)", "  before_action loader", "  prepend_before_action Loaders::User", "  around_action UserLoader"]) {
    assert.deepEqual(m(object), ["U", "U"], object);
  }
  // With no instance variable in what the guard reads, an object callback takes nothing away.
  assert.deepEqual(marks({ ...PLAIN, "app/controllers/notes_controller.rb": ctrl("NotesController", `  before_action UserLoader\n  before_action :require_login\n\n  def require_login\n    redirect_to login_path unless session[:uid]\n  end\n${actions("index", "show")}`) }), ["P", "P"]);
});

test("rails: a cookie is sealed by the accessor read through, cookies.signed or cookies.encrypted, never by its key", () => {
  const m = (cookie) => marks({ ...PLAIN, "app/controllers/notes_controller.rb": ctrl("NotesController", `  before_action :prepare\n\n  def prepare\n    redirect_to "/login" unless User.find_by(token: ${cookie})\n  end\n${actions("index", "show")}`) });
  for (const cookie of ["cookies[:signed_token]", 'cookies["unsigned_token"]', "cookies.fetch(:encrypted_id)", "cookies[:encrypted]", "request.cookies['signed']", "request.cookie_jar[:user_id]", "request.cookie_jar.permanent[:user_id]", "cookies.to_hash.signed[:token]", "request.parameters[:uid]", "request.GET['uid']", "request.path_parameters[:uid]"]) {
    assert.deepEqual(m(cookie), ["U", "U"], cookie);
  }
  for (const cookie of ["cookies.signed[:token]", "cookies.encrypted[:token]", "cookies.permanent.signed[:token]", "cookies.permanent.encrypted.fetch(:token)", "cookies.signed[:unsigned]", "request.cookie_jar.signed[:user_id]", "cookies.signed_or_encrypted[:user_id]"]) {
    assert.deepEqual(m(cookie), ["P", "P"], cookie);
  }
  assert.deepEqual(m("cookies.permanent[:signed]"), ["U", "U"]);
});

test("rails: request input that is not a credential is a way past a guard, read across lines and through helpers", () => {
  const cases = [
    // An alternative to the session, on the line before the check.
    ["  before_action :prepare\n\n  def prepare\n    uid = session[:user_id] || params[:user_id]\n    @user = User.find_by(id: uid)\n    redirect_to login_path unless @user\n  end", ["U", "U"]],
    ["  before_action :prepare\n\n  def prepare\n    redirect_to login_path unless current_user\n  end\n\n  def current_user\n    @current_user ||= User.find_by(id: session[:user_id]) || User.find_by(id: request.headers['X-User-Id'])\n  end", ["U", "U"]],
    ["  before_action :prepare\n\n  def prepare\n    redirect_to login_path unless request.env['HTTP_X_REMOTE_USER']\n  end", ["U", "U"]],
    ["  before_action :prepare\n\n  def prepare\n    redirect_to login_path unless current_user\n  end\n\n  def current_user\n    User.find_by(auth_token: cookies[:remember_token]) || User.find_by(id: session[:user_id])\n  end", ["U", "U"]],
    // A helper the condition calls, through a conditional callback: not credited, so not checked.
    ["  before_action :redirect_to_login, unless: :signed_in?\n\n  def redirect_to_login\n    redirect_to login_path\n  end\n\n  def signed_in?\n    session[:user_id].present? || params[:preview].present?\n  end", ["U", "U"]],
    // The same with the session alone, a signed cookie, or the Authorization header.
    ["  before_action :redirect_to_login, unless: :signed_in?\n\n  def redirect_to_login\n    redirect_to login_path\n  end\n\n  def signed_in?\n    session[:user_id].present?\n  end", ["P", "P"]],
    ["  before_action :prepare\n\n  def prepare\n    redirect_to login_path unless current_user\n  end\n\n  def current_user\n    User.find_by(id: cookies.signed[:user_id]) || User.find_by(id: session[:user_id])\n  end", ["P", "P"]],
    ["  before_action :prepare\n\n  def prepare\n    digest = Digest::SHA256.hexdigest(request.headers['Authorization'] || '')\n    @key = ApiKey.find_by(hashed: digest)\n    return head(:unauthorized) unless @key\n  end", ["P", "P"]],
    ["  before_action :prepare\n\n  def prepare\n    head :unauthorized unless ApiKey.find_by(token: request.authorization)\n  end", ["P", "P"]],
    // Refusing when the credential checks out is no guard.
    ["  before_action :prepare\n\n  def prepare\n    head :unauthorized if ApiKey.find_by(token: request.headers['Authorization'])\n  end", ["O", "O"]],
    // Another header is not the Authorization header, whatever it is called.
    ["  before_action :prepare\n\n  def prepare\n    digest = Digest::SHA256.hexdigest(request.headers['X-Api-Key'] || '')\n    @key = ApiKey.find_by(hashed: digest)\n    return head(:unauthorized) unless @key\n  end", ["U", "U"]],
  ];
  for (const [body, want] of cases) {
    assert.deepEqual(marks({ ...PLAIN, "app/controllers/notes_controller.rb": ctrl("NotesController", `${body}\n${actions("index", "show")}`) }), want, body);
  }
});
