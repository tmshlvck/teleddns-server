# AGENTS.md — working on teleddns-server

Orientation for developing **on** this codebase. Read this, then the docs it
points to. The design + requirements (behavioral contracts, high-level decisions,
status) are in [`PRD.md`](PRD.md); operator usage and the deployment runbook are in
[`README.md`](README.md); the DDNS wire protocol as clients see it (and where it
deviates from the dyn API) is [`DYNDNS2.md`](DYNDNS2.md) — keep it in step with
`src/ddns.rs`, it is what client authors implement against.

## What this is

A Rust rewrite of a co-located DNS + Dynamic-DNS control-plane for a Knot DNS
master, built on the [`relativelylight`](https://github.com/tmshlvck/relativelylight)
back-office library (a **crates.io dependency**, `version = "0.5"` in `Cargo.toml`). The library
provides the SeaORM CRUD engine + metadata, the server-rendered admin UI
(`crud::Admin` — plain HTML fragments, no JavaScript framework), and `auth`
(users/groups/sessions/login/profile, argon2id, TOTP, API keys, the `Authz` gate). Everything
DNS-specific is app code, and so is every route: the library contributes none.

## Before you start — fetch first

**`git fetch` before branching, and before changing anything on `master`.** The
authoritative history is `origin/master` on GitHub, and this repository is worked on
from more than one machine, so a local `master` is only ever a claim about the past.

```sh
git fetch origin
git log --oneline master..origin/master     # empty = you are at the tip
git status -sb                              # "[behind N]" = stop and pull
```

Not a formality. It has already cost real work once: a branch was started from a local
`master` that was **seven weeks and seven commits stale** — including two releases
(`v0.4.2`, `v0.4.3`) — and the divergence only surfaced at the next `pull`, as a
five-file conflict in the middle of a rebase of a 1,700-line change. Everything was
recoverable, and an hour went into recovering it. Thirty seconds of `git fetch` at the
start would have avoided all of it.

Two related habits, for the same reason:

- **`pull` here rebases** (`pull.rebase` is on), so a pull onto unpushed local commits
  *replays* them and can stop mid-way. `git config pull.ff only` makes a diverged pull
  refuse instead, which is the safer default when work is in flight.
- **Push a branch when you finish it**, rather than letting local commits accumulate
  across sessions — an unpushed commit is invisible to every other machine, including
  the one that will make the next conflicting change.

## Build / test / run

```sh
cargo build
cargo test                 # unit tests live next to the code (mod tests)
cargo clippy
cargo run -- serve         # http://127.0.0.1:8080/  (logs the seeded admin password once)
```

`db_dsn: sqlite://…` for single-node, `postgres://…` for larger. The default
`backend: log` is a no-op that logs the rendered zone — safe for dev with no
Knot. Quick manual loop: `TELEDDNS_DB_DSN=sqlite::memory:
TELEDDNS_LISTEN_ADDR=127.0.0.1:8080 cargo run -- serve`, grab the logged admin
password, log in at `/`, mint a key on `/profile` (the API-keys card below
password + 2FA), then exercise `/api/...`.

## Module map (`src/`)

| File | Role |
|---|---|
| `main.rs` | CLI (`serve`, `--version`, `admin reset-password [--break-glass]`, `admin import`) |
| `config.rs` | layered YAML config (defaults → file → env → flags) |
| `db.rs` | connection; SQLite DSN normalization |
| `app.rs` | `AppState`, router composition, server bootstrap, admin seed |
| `model/` | SeaORM entities: `zone` (SOA inline), `rr` (one table per type, macro), `roles` (zone_role/rr_role), `sync_task`, `idempotency`, `audit` |
| `migration/` | versioned `sea-orm-migration` steps (auth tables via the library + app tables + audit) |
| `authz.rs` | `Level` algebra, the `min()` cap, `effective_level`, `user_groups` |
| `principal.rs` | resolve HTTP Basic / API key → `Principal`; the one place credential failures are counted + metered (keys: `Auth::identify_key`, which brakes them itself) |
| `stats.rs` | the numbers `/healthcheck`, `/metrics` and the dashboard all report — one `Stats::gather`, one `warnings()` predicate, so the three can't disagree |
| `sync.rs` | serial bump + push enqueue (called from RR/zone `after_save` hooks and write paths) |
| `audit.rs` | audit sink: `WriteObserver` for admin/auth writes + `record()` for DDNS/API/CF; writes the `audit` table |
| `ddns.rs` | dyndns2 endpoint |
| `api/` | native JSON API: `record_view` (unified type-discriminated mapping), `zones`, `records`, `idempotency`, `openapi` (the **whole** OpenAPI document — native + CF + DDNS, hand-written) |
| `cfapi/` | Cloudflare facade (`/client/v4`) |
| `backend/` | `Backend` trait, `log` + `knot` impls, `worker` (journal drain), `zonefile` (BIND render) |
| `ops.rs` | `/healthcheck` + `/metrics` |
| `net.rs` | just two middlewares (source admission via `ip_src_allowed`/`ops_ip_src_allowed`, access log — the library ships no logging, so the request log is ours). Neither resolves an address — both read the `RealIp` extension `relativelylight::middleware::resolve_real_ip` fills at the outermost layer. CIDR rules are parsed by `relativelylight::net::parse_nets` (both families; a `::ffff:` rule folded to IPv4), matched with `contains` against the canonical `RealIp` |
| `metrics.rs` | Prometheus registry + instruments |
| `sso.rs` | build relativelylight `Sso` (OIDC) from config; login-page buttons |
| `web/` | the console, a plain MPA: `mod.rs` (page shell + the `get`/`post` handler pair behind `/admin/{entity}` + the login/profile/CSRF chrome + the profile's timezone card), `entities.rs` (the CRUD engine: every managed entity's labels, help and validators), `dashboard.rs` (the landing page) |
| `templates/` | the two askama templates the app owns: `shell.html` (the only `<html>` in the tree) and `dashboard.html` |
| `zoneimport.rs` | BIND zone-file parser for `admin import` |

## Design invariants — keep these

- **The app owns the roots.** Since library 0.3 `relativelylight` contributes **no routes at all** —
  only HTML fragments and a write path. `app.rs` owns the axum router, `web/mod.rs` owns the page
  shell (Bootstrap 5's *stylesheet*, `crud::CSS`, and the library's two inlined scripts `crud::JS` + `time::JS`), and `api/openapi.rs`
  owns the whole OpenAPI document.
- **One name for the admin group.** `app::ADMIN_GROUP` drives `Auth::profile_managers`, the
  console gate in `web/entities.rs`, the Superadmin decision in `authz::user_groups`, the first-start seed,
  and `--break-glass`. Never write the literal `"admin"` again — a mismatch mints an
  "admin" outside the group the gate checks.
- **A credential is its owner — nothing more.** `principal.rs` fills `Principal` from the *user*
  (groups + the Superadmin flag, read live from the DB); a bearer token contributes no rights and
  carries no level. To narrow a device, give the device its own account and grant, never a weaker
  key. If you find yourself adding a per-credential capability field, that is the L1/L2/L3 ladder
  growing back.
- **One authorization model, three surfaces, two predicates.** DDNS, the native API and the CF
  facade all resolve a `Principal` and then call `authz::zone_manager` (the whole zone: any type,
  any operation) or `authz::rr_manager` (create/update the A/AAAA at one name). Roles are nested
  scopes, not numbers — there is no arithmetic and no level column. The console is
  Superadmin-only via the library's `GroupReadWrite` gate. Never add a second authz path.
- **Successful writes are not rate-limited on any surface** — DDNS, the native API and the CF
  facade all trust an authenticated, authorized caller (this is a fleet's own server, not a public
  service), and the backend is protected structurally by the journal's per-zone coalescing. The one
  thing braked is *failed* credentials; `abuse`/`429` means a lockout, nothing else. Don't reintroduce
  a per-request budget without an operator-visible store and an whitelist — see the lockout tables
  for the shape that would take.
- **Credential checks go through `principal.rs`, which brakes them with the library's own
  counters.** `from_basic` / `from_bearer` / `from_token` consult `AppState::{usernames, ips}`
  (relativelylight's `auth::lockout`, from `Auth::username_lockout()` / `ip_lockout()`) *before*
  touching the secret, and record a rejection afterwards — that's also the only place the
  `auth_failures` metric is incremented, so don't re-count at the call site. **Never add a second
  limiter:** account failures share one DB row with the console login, which is what makes a
  lockout mean the same thing everywhere and makes "delete the row in the console" the unlock. A
  lockout is `AuthError::Locked(retry)`; each surface renders it in its own vocabulary (429 +
  `Retry-After`, `abuse` on DDNS). A request with no credential at all is *not* counted, and an
  *authenticated* check (the profile password) is not limited at all. If you add a credential
  source, route it through here.
- **The dashboard is the one page with a client runtime, and it stays contained.** It loads Chart.js
  from a CDN — **pinned and SRI-checked**, because that page carries a Superadmin session and a
  substituted script would run with it — and refreshes itself by re-fetching *its own URL*, parsing
  the HTML, and swapping three elements (`#warnings`, `#windows`, `#panels`) plus the chart's data.
  So: **no JSON endpoint** (the data is baked into a `<script type="application/json">` the server
  renders), no HTMX, no Alpine, and no client-side state beyond the `Chart` object. A full reload
  would replay Chart.js's entry animation every 30 seconds; `update('none')` does not. Without
  JavaScript the `<noscript>` meta-refresh still reloads the page and every number is still there —
  keep that true. This is a *viewer* on one read-only page, like Swagger UI on `/docs`; it is not
  licence for the console to grow one.
- **The console is a multi-page app; keep it that way.** One `get` renders (`render_for`), one
  `post` on the *same path* writes (`submit`), and a write answers `303`. The view — page, sort,
  filters, search, which entity, which dialog is open — lives in the **query string** and nowhere
  else, so every screen is a link. There is no JSON between browser and server, no client-side
  state, and no script file. The shell inlines the library's two small scripts — `crud::JS` (the
  dialogs become real modals, with Esc) and `time::JS` (sets the zone cookie) — and the light/dark
  toggle; all three are enhancement, and every page works without them (plainer, in UTC, light).
  Swagger UI on `/docs` is a viewer for the *machine* API, not part of the console. If you reach for
  `fetch`, you are rebuilding the thing 0.3 deleted.
- **Both handlers must build the same panel.** `web::panel()` is a *function* for that reason: a
  link the read side renders has to be a write the post side accepts, and `submit` refuses an
  entity the panel doesn't list before it consults any gate. Never inline one of them.
- **Cookie-authenticated writes need the CSRF token.** relativelylight's own forms and
  the `crud` engine (`engine.csrf(auth.csrf())` in `web/entities.rs`) render and enforce it. The app
  owns no cookie-authenticated form of its own any more (0.5 took the API-key card over); one added
  must carry `Csrf::hidden_input(&s.csrf)` from the `ProfileSection` and check `Csrf::verify`.
  Bearer-authenticated surfaces are exempt by design, so `/api` and `/client/v4` stay
  header-only.
- **The library schedules nothing; the worker does.** `relativelylight` spawns no tasks, so
  `Auth::prune` (expired sessions on *both* clocks + expired lockout rows) is called hourly from
  `backend::worker`, next to the reconcile and full-resync passes (0.5 removed the free `auth::prune`;
  only the handle knows our `session_idle_secs`). Missing a prune is harmless
  — expired rows read as absent — so it stays best-effort.
- **One address, resolved once, at the edge.** `relativelylight::middleware::resolve_real_ip` is the
  **outermost** layer in `app.rs` (`Router::layer` wraps, so it is the last one added) and is
  *mandatory*: it puts the caller's canonical address in the request as `RealIp`, and the login
  lockout, `net.rs`'s two middlewares, every handler and every audit row read that one value. Never
  re-derive an address from headers — that is how a log line and the event it described came to name
  different clients. `config.trust_proxy` reaches exactly one place, the `TrustProxy` state on that
  layer; the server must serve with `into_make_service_with_connect_info::<SocketAddr>()`. A handler
  takes `RealIp(ip): RealIp` and gets an `IpAddr`, never an `Option` — a request whose source cannot be
  established is a `500` at the edge, not a guess downstream. A stranger topology (a CDN header) means
  writing a middleware that inserts `RealIp` itself, not a config knob.
- **Logging is ours, all of it, and it goes to stdout.** relativelylight writes nothing to stdout or
  stderr and ships no access log — deliberately, so the app picks the shape. `net.rs` owns the request
  line: a `tracing` event, so it carries the query string (for `/nic/update` the query *is* the
  request), the User-Agent, and a level `config.debug` can move. Don't reach for a library layer that
  isn't there.
  **`config.log_access` decides whether that layer is installed at all** (`app.rs`), rather than
  having the middleware check a flag and return early — off should cost nothing per request. It is
  the only log with a switch, because it is the only one a reverse proxy duplicates.
- **One password policy, one wiring.** `config.password_level` feeds `Auth::password_policy`, and
  that one setting screens the profile + manager pages **and** the console's user form, which is
  `auth::user::meta_model(&auth)` (0.5) and takes its validator from the `Auth`. Don't configure the
  user table by hand again: a second wiring is the documented way around the first. The console sets
  an account's *first* password only (`create_only`); every later one is the manager page's, which
  also signs the account out. It governs typed input only — `admin reset-password` and the
  first-start seed must always be able to set a password.
- **Every mutation bumps the serial + enqueues a push.** RR/zone create+update go
  through SeaORM `ActiveModel::insert/update`, whose `after_save` hooks call
  `sync::*`. **Deletes fire no hook at all** — every delete path is a set-based
  `DELETE … WHERE` — so each one enqueues explicitly: the native API and CF through
  `record_view`, zone-delete in `api::zones`, and the console through
  `sync::Deletion::capture` + `apply` in `web::admin_save`. If you add a write path,
  keep this contract; a delete that skips it leaves the backend serving records the
  console says are gone, with no serial change to make any secondary notice.
- **Console deletes are handled by a write observer, not by the handler.** A delete
  through the crud engine fires no SeaORM hook, so `sync::DeleteSync` reads
  `WriteEvent::before_rows` — every row the delete removed, which relativelylight
  **0.3.1** added for this — and bumps + enqueues the zones they belonged to. Two
  details that fail **silently** if got wrong: the engine embeds a relation under its
  own name (`"zone": {"id": 7, …}`, never `zone_id` — hence `sync::zone_id_of` and its
  test), and the serial bump matters more than the push, because a re-push carrying an
  unchanged serial leaves every secondary on the old copy.
- **Two sinks, one hook.** `Crud::on_write` takes a single observer, so `web::entities`
  fans out to `audit` (records the write) and `sync::DeleteSync` (reacts to it). Keep
  them separate: recording and reacting are different jobs, and a failure in one must
  not swallow the other.
- **A delete audits one row per record.** `before_rows` is what makes that possible —
  before it, "delete selected" and "delete all matching" wrote a single row naming the
  *table* and nothing else, because a bulk delete has no `key` and no `before`. A log
  that cannot say what was deleted is not an audit log, and a record removed by mistake
  is exactly what someone comes to it to reconstruct.
- **The published APIs are ours, and they are the only ones.** The native API, the CF facade and
  DDNS are hand-written (unified type-discriminated records, opaque ids), and `api/openapi.rs`
  describes exactly those three — it is the whole document. The console has **no** API behind it;
  0.3 removed the generated CRUD wire that existed only to feed the old JavaScript. Don't publish a
  new surface to make a page work: a page is a handler.
- **Three surfaces, one set of numbers.** `/healthcheck`, `/metrics` and the dashboard all read
  `stats::Stats`, and "is anything wrong" is `Stats::warnings` — one predicate, so a WARN on the
  healthcheck and a red banner on the dashboard always mean the same thing. Add a number there, not
  in a handler. **The backend is asked once**: `Backend::status()` returns liveness *and* its own
  status line in one call, because on knot that call is a `knotc` subprocess and three consumers
  wanting a piece of it must not mean three spawns.
- **Counting is the database's job.** `stats::activity` asks the audit log for six windows with
  `WHERE ts >= ? GROUP BY source` — covered end to end by `ix_audit_ts_source` (`m0006`). Never
  fetch a day of rows to add them up in Rust: on a DDNS fleet that is the largest table in the
  deployment. If you add a window or a column, check `EXPLAIN QUERY PLAN` still says
  `COVERING INDEX`.
- **The Knot template is per zone, resolved in one place.** `zone.template` (nullable) wins, else
  `config.default_knot_template`; the **worker** does that fallback, because it is the one place
  holding both the zone row and the config, and `Backend::push_zone` takes an already-resolved name
  so no backend ever reads `Config`. Two consequences worth keeping: `ensure_declared` caches
  `(origin, template)` and **re-sets a zone whose template changed** — moving a zone onto a
  `dnssec-signing` template *is* how signing is switched on, so an origin-keyed cache would silently
  make the feature a no-op; and "ours" for orphan pruning is `default_knot_template` ∪
  `knot_templates`, so a zone under an unlisted template is never deleted and never recognised.
- **Both template surfaces or neither.** `config.knot_templates` gates the console's zone form
  (`MetaField::options` in `web/entities.rs` — a `<select>` *and* a membership check) **and**
  `api::zones::parse_template`. Same shape as the password-policy invariant above: wire one and you
  have built the documented way around the other. Empty list = unrestricted on both, with
  `dns::check::template_name` as the syntactic floor on both.
- **Everything that depends on a row cascades from it.** `auth_api_key.user_id` (the library's
  since 0.5; `m0008` gave our old `api_key` the same, and `m0010` renamed it), both grant tables'
  `group_id` / `zone_id`, and every `rr_*.zone_id` are `ON DELETE CASCADE` — declared on the entity
  (so a fresh database gets it) *and* rebuilt by `m0008` / `m0009` (so an upgraded one does). A key
  **is** its owner, a grant naming a deleted group or zone grants nothing, and a record without its
  zone is unreachable by every read path. In each case the rows also **blocked** the delete, which
  is the shape of the bug relativelylight 0.3.2 fixed in its own tables: the same `409`-with-no-way-
  forward was in ours. Deleting a zone now means the same thing on both surfaces — it already did
  in `api::zones::delete`, which deletes the records by hand, while the console simply could not.
  **Adding a table that hangs off another? Give it `on_delete = "Cascade"` and say why, or say why
  not.** The default is `NO ACTION`, which reads as a decision and almost never is one.
- **A cascade is invisible to the audit log, so a zone delete looks first.** Rows the *database*
  removes fire no `WriteEvent` — no application code deletes them, and by the time an observer runs
  they are gone. A zone deletion that recorded only `zone/7` could not be used to reconstruct what
  was in it, which is the one thing someone opens the audit log for. So both surfaces snapshot the
  records before deleting (`audit::snapshot_zone_records`) and write one row per record afterwards:
  `web::zone_records_about_to_go` for the console, `api::zones::delete` for the API. This is the one
  place the app still has to reconstruct what the library's delete will match — unavoidable, because
  `WriteEvent::before_rows` can only carry rows the engine itself removed. **If you add another
  cascade, ask what it makes invisible.**
- **A migration that adds a column must be guarded by `has_column`.** `m0001_init` builds its tables
  from the **live** entity definitions, so the moment a model gains a field, `m0001` starts creating
  it too — a fresh database then has the column before the `ALTER` step runs, and an unguarded
  `add_column` is a `duplicate column name` at boot. `m0003` and `m0007` are the worked examples.
  The same holds for the library's tables — `m0001` builds them from the live
  `auth::table_create_statements` — so `m0010` guards each of 0.5's `auth::upgrade` statements.
- **A shipped migration is never renumbered.** `Migrator::migrations()` is the truth; the two
  `TODO-*.md` plans carry *proposed* numbers that go stale the moment anything else ships. Check the
  vec before picking one, and renumber the plan, not the code.
- **Records are one table per RR type**, generated by the `rr_entity!` macro. Add
  a type by adding a macro line + arms in `record_view`, `zonefile`, `zoneimport`,
  and the admin panel list.
- **Integers must match the column width.** The library's SeaORM backend was
  patched to coerce JSON integers to the column's actual width (i64 serials/
  timestamps). Keep timestamps `i64` (Y2038).

## Known gaps / deferred

- **SSO** is wired via relativelylight's `sso` module (`src/sso.rs` builds
  `relativelylight::auth::sso::Sso` from config; routes merged in `app.rs`). The
  config→library group-rule mapping is a subset: username-claim rules become
  global regex/equals username rules; other claims become exact-value rules
  (regex on a non-username claim is ignored). See `src/sso.rs`.
- **Native list pagination** reads the zone's rows then paginates in memory
  (correct; a DB-level cross-table optimization is deferred).
- **CORS** is still not added; the only network filter is the CIDR source-admission list
  (`ip_src_allowed`). Everything else on the old list of gaps has landed: real-ip resolution is the
  library's `resolve_real_ip` layer (see the invariant above), CSRF covers every cookie-authenticated
  write, and 0.2.0 brought re-auth before a password/2FA change, session invalidation after a password
  change, and TOTP recovery codes; 0.5 brought re-auth through the IdP for SSO accounts (a
  **Confirm with …** round trip before a sensitive change). Passkeys exist in the library (feature
  `passkeys`) but are **not** turned on here: it is ~130 crates and an `rp_id`/origin to configure,
  and nothing asked for it yet. Turning it on is the feature, `Auth::passkeys(..)`, and
  `auth::passkey::meta_model()` in the Accounts group; the tables already exist (`m0010`).
- **Timezones are done.** The DB and the APIs stay UTC; the picker is relativelylight 0.5's
  `time::picker` (every zone the host knows — there is no configured list any more) driven by
  `time::JS`, which sets a cookie and reloads, with no route behind it; a first visit takes the
  browser's zone. The **server** formats every timestamp with that cookie — table cells, datetime
  inputs and the CSV export alike, so an export matches what is on screen. **The picker lives on
  `/profile`, not in the navbar** — a personal setting belongs with the other ones, and the navbar
  stays navigation. It is `web::tz_section`, a `profile_card` from `Auth::profile_extra`. Because it
  is not on every page, **every page names its zone in the navbar** ("TZ: …", linking to the card's
  `#timezone` anchor once someone is signed in). Don't put the picker back in `shell.html`.
- **One shell, one navbar, for every page** (`Shell::new`). Since 0.5 the library hands
  `login_shell`, `profile_shell` and `csrf_rejection` the request's `Parts`, so its pages get the
  same chrome as ours: the active item, the zone. `who` decides whether the links appear at
  all — Superadmins only, since Dashboard and Console are `403` for anyone else; it is the *caller*
  on a manager's `/profile/{id}` too, which is the right name for the navbar. A badge by the name
  says when the account should choose a new password (`Identity::password_change` — 0.5 flags an
  account whose password someone else set, e.g. in the console). The right-hand side is drawn the way
  climb draws it: the zone, then the name as a `<details>` menu holding Profile and Log out (a
  disclosure, not a Bootstrap dropdown, which would need the JS bundle), then the theme toggle. The
  typography is deliberately quiet: a regular-weight brand, and `fw-medium` only on the current item
  and the name.
- **A user's credentials page is linked from the console.** `auth::user::meta_model` links each
  account's id to the library's manager page, `/profile/{id}` — the only path that turns off another
  user's 2FA and the reset that revokes the target's sessions and re-authenticates the admin. The
  console's form sets an account's *first* password only.
- `relativelylight` is a **crates.io dependency** (`version = "0.6"`), which for a `0.x` crate is one
  compatible range: a patch release is picked up, a behaviour break bumps the minor and is not (0.4.1
  was the exception: it broke in a patch, though not in anything we use — read the changelog even for a
  patch), and `Cargo.lock` pins the exact version regardless. We are on **0.6.0**. What 0.6 changed
  for us (library `docs/MIGRATION-0.6.md`): `Admin::table(Table::new(..))` replaces `entity_with`;
  field hooks are setters (`on_write_str(dns::normalize_label)`, no `WriteTransform`); a row label is
  `label_column` / `label_sql`, never a closure, and `crud.check()` runs every label at startup (so
  `build_engine` is `async` and fallible); `Auth::profile_managers` replaces `admin_group`;
  `IpLockout` takes an `IpAddr`; `Lockout`'s fields are private (log the config values instead);
  `net::in_nets` is gone (`net.rs` matches with `contains`); and a constraint the database refuses
  comes back from `Admin::submit` as `Outcome::Invalid` (a `422` with the form), not a `409`. What 0.5 changed
  for us (library `docs/MIGRATION-0.5.md`): only `sso` is a feature now (the rest is always
  compiled); everything in `crud` is imported from `crud::` (no `crud::ui::`/`seaorm::`/`engine::`);
  the engine's settings (`csrf`, `on_write`) are set on the `Engine` after `crud.into_engine()`; the
  accounts panel is the library's `meta_model()`s; **API keys are the library's** (`Auth::api_keys`
  for the profile card, `Auth::identify_key` for the bearer check, `auth_api_key` — our `api_key`
  renamed by `m0010`); the profile page is a grid of `profile_card`s; and the auth tables grew six
  columns and three tables (`m0010`). A row's link is `MetaModel::view_path`, a display formatter is
  `MetaField::format_cell`, both on the model. We still do **not** serve the relation `Picker`
  (`picker_path`): a relation past `picker_threshold` (50) stays a `<select>` of every row, which is
  fine for a zone list, and "+ New" / relation links (`picker_create`, `picker_view`) need it.
  0.4.0 moved to **SeaORM 2.0** —
  our entities and `DatabaseConnection` go straight into `MetaModel::new` / `Crud::new` / `Auth::new`,
  so `sea-orm` and `sea-orm-migration` in `Cargo.toml` must be the same major as the library's. What
  2.0 changed in our own code: a hand-built `Statement` goes through `query_one_raw` /
  `query_all_raw` / `execute_raw`; `DatabaseBackend` is `#[non_exhaustive]`; and `Expr`'s
  `.add` / `.div` / `.count` moved to `sea_query::ExprTrait`. **Import `ExprTrait` in the narrowest
  scope that needs it** — a block or a closure, never a module or a function: it is implemented for
  every `Into<Expr>`, so in scope it captures `i64::max` and `Value::is_null` (`stats.rs` hit exactly
  this). Tables `m0001` creates come out slightly different under 2.0 — on SQLite `i64` columns are
  `integer` where 1.1 wrote `bigint` (the same 64-bit affinity), on PostgreSQL `id` is an identity
  column where 1.1 made it `serial` — so a fresh database and an upgraded one differ in DDL but not
  in behaviour. Don't "fix" either toward the other. Of 0.4's own changes we took
  `WriteEvent::actor` (`audit.rs` — a
  self-service password change rotates the session before its event fires, so the cookie names
  nobody). From 0.4.1 we took `Auth::on_error`
  (`app::LogErrors` — a DB failure at login still answers the visitor `401`, and is logged here rather
  than lost). 0.4.2 made askama **private** to the library — no template type of it is public — so
  our askama is ours to version (0.16, without `config`: no `askama.toml`, and that feature pulls the
  unmaintained `basic-toml`). 0.4.3's `ProfileSection::headers` is what lets the profile card
  preselect the caller's zone. 0.3.0 before it re-homed the web UI in Rust: `Crud::new(db)` lost its mount path, `render()` became `async render_for(&headers, &state)`,
  writes need a `post` route calling `submit(&headers, ip, &body, &state)` (raw `Bytes` — a CSV
  import is a real file upload), `Table::format` takes a Rust closure instead of a string of
  JavaScript, `Auth::profile_extra` is handed a `ProfileSection` (identity **and** this request's
  CSRF token), and the `openapi` feature, the
  JSON/metadata API and `Crud::into_router` no longer exist. **Reads are gated now** — `render_for`
  answers 401/403 itself rather than rendering rows a caller may not read. The 0.2.0 defaults it
  inherits are still in force: CSRF on the auth forms, the DB-backed login lockout, the mandatory
  `resolve_real_ip` layer, `set_password` as a reset plus `reset_admin_access` for break-glass, an
  empty input on a *nullable* column stored as `NULL`, `NOT NULL` columns enforced as `required` (a
  hook-stamped column must be `read_only`), and `#[non_exhaustive]` public types (build them from
  `Default` + setters, never a struct literal). Moving to `0.7` will be a read of the library's
  `CHANGELOG.md` and `docs/MIGRATION-*.md`, not a version bump.
- **Audit** is written by `audit.rs`, and **every path that writes or deletes app state goes through
  it** — there are exactly three ways in: the `WriteObserver` relativelylight fires for the admin
  auto-CRUD + auth handlers (sign-ins and API-key mints/revokes included, since 0.5);
  `Audit::record` (DDNS/API/CF, principal + `RealIp` already
  resolved); and `Audit::record_local` for the paths with no request behind them (`admin import`,
  `admin reset-password`, the first-start seed, the retention pass), actored by the shell user with
  `auth_type: local`. `audit::SOURCES` is the vocabulary — add a surface, add it there, and it shows
  up in the console's column help. Rows land in the read-only `audit` table; retention is app-side
  (`audit_retention_days`, pruned at startup — and the prune audits itself, since it is the one thing
  that removes rows). What is *not* audited is machinery, not action: `sync_task`, the idempotency
  store, `last_used_at`, sessions, lockout counters. A future `admin` CLI to dump/clear the log is
  anticipated but not implemented.
- **There is no generic "audit every DB write" hook, on purpose.** SeaORM offers no connection-level
  write interceptor, and the per-entity `ActiveModelBehavior` hooks that do exist (`after_save`, used
  by `sync.rs`) see the row and nothing else — not the actor, not the auth type, not the client
  address, which is most of an audit row. They also don't fire for the bulk deletes every delete path
  uses. So auditing stays at the call site, where the principal is in scope, and the *contract* rather
  than a hook is what keeps it complete: a new write path calls `record`/`record_local` before it
  returns. **The `source` on a library-emitted event is stored verbatim** — the library names its own
  emitters (`observe::WriteEvent::source`, a `&'static str` at each emission site), teleddns names its
  own at the `record`/`record_local` call site, and nothing is translated in between. The `crud` →
  **`autocrud`** rename is relativelylight's own and **landed in 0.3**, so new rows say `autocrud`
  while rows written under 0.2.x keep `crud` — nothing rewrites them, which is why `audit::SOURCES`
  lists both and must go on doing so.
- **Input validation** lives in `dns::check` — typed field predicates built on
  `relativelylight::validate`, shared by the DDNS/native API/CF write paths, `admin import`, **and**
  the admin CRUD forms (wired via `MetaField::validate_str`/`validate_int` in `web/entities.rs`). Every
  name-shaped field composes the two primitives `check::dns_label` (one label) and
  `check::fqdn_hostname` (absolute name) — `record_label`, `ddns_hostname`, `target_name`,
  `hostname`, `zone_origin` are all thin wrappers, so all surfaces reject exactly the same junk. The
  bar is the **rendered zone file**: whitespace, newlines, commas, over-long labels or control
  characters must never reach the DB, or Knot rejects the zone on reload. The bar is *not* "must be
  a hostname" — `dns_label` takes the LDH set plus `_` **and `/`**, which is exactly what libknot
  renders unescaped, so **RFC 2317** classless reverse delegation (`0/27` as an owner, in a CNAME/NS
  target, and as a child zone's origin) is an ordinary name here. Knot writes that slash literally
  into the zone-file name too, so `backend::knot` creates the directory such an origin implies.
  Quoted rdata (CAA value, NAPTR flags/service/regexp) is capped at one 255-octet character-string by
  `check::char_string`; TXT is the exception — long values are legal and `backend::zonefile`
  splits them into 255-octet strings. Add a new RR field or type? Add its `check::*` validator
  (built on the primitives) and wire it on every surface: the `reg_rr!` macro in `web/entities.rs`, the
  `write_record` arm in `api/record_view.rs`, and the OpenAPI body doc in `api/openapi.rs`.

## Releasing

The version in `Cargo.toml` is deliberately **not** bumped as features land; it is set at release
time in its own commit (`Release 0.4.4`), together with the [`CHANGELOG.md`](CHANGELOG.md) entry,
and tagged `vX.Y.Z`.

**The number does not encode compatibility.** Nothing depends on this crate — it is an application,
never published — so semver's mechanical meaning does not apply and a breaking change does not have
to bump the minor. Versions simply increment. That puts the whole weight on the changelog, so two
things every release note must carry, because neither is visible from a version number:

- **Any config key that changed.** `Config` is `deny_unknown_fields`, so a renamed key is a hard
  startup error — deliberately, and useless if the operator is not told which one.
- **That the upgrade is one-way.** Once a migration has run, the previous binary refuses to start
  (`sea-orm-migration`: "Migration file of version '…' is missing"). Rolling back means deleting
  that `seaql_migrations` row by hand and undoing what it did.

**Not published to crates.io.** This is an application, not a library — `cargo publish` would be a
mistake rather than a step. Nothing enforces that; `publish = false` in `Cargo.toml` would, if it is
ever worth the line.

## Conventions

SeaORM 2.0 (must match the library), axum 0.8, askama 0.16 (need not — the library's is private). `utoipa` is gone with the
OpenAPI generator — the document is `serde_json` in `api/openapi.rs`. Match the
surrounding terse, well-commented style; keep doc comments current (they carry
the contract). Errors on the API are `{ "error": … }` with the right status
(400/401/403/404/422/500); the CF facade uses the CF envelope. HTML the app
writes itself goes through `crud::esc_str` (or an askama template, which
escapes for you) — never `format!` a database value straight into a page.
