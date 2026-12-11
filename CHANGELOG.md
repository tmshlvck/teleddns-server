# Changelog

Notable changes to `teleddns-server`, newest first. Releases before 0.4.4 predate this file — their
history is in `git log`, and each was tagged `vX.Y.Z`.

**On version numbers.** This is an application, not a library: nothing resolves it by version, so the
major/minor/patch split carries no mechanical meaning and is not used to encode compatibility.
Versions increment; **anything an operator must do is called out under "Upgrading" in the entry**,
whatever the number does. Read that section, not the digits.

## [0.4.13] — 2026-12-11

A security release: dependency updates only. **No config key changed and no migration was added**,
so this upgrade is not one-way: 0.4.12 still starts on a database 0.4.13 has run on.

### Upgrading

- Nothing to do. Every host should take this one: an unauthenticated request can crash 0.4.12 and
  earlier.

### Security

- **serde_json 1.0.154 → 1.0.157** (RUSTSEC-2026-0650, -0649, -0659). The one that reaches
  teleddns is RUSTSEC-2026-0650: parsing deeply nested JSON could overflow the stack and abort the
  process. The native API's and the Cloudflare facade's create/update handlers parse the body
  before checking the credential, so any caller admitted by `ip_src_allowed` could take the server
  down with one request and no key.
- Yanked releases replaced: serde, serde_core and serde_derive 1.0.230, pin-project-lite 0.2.19,
  ecdsa 0.17.1.

## [0.4.12] — 2026-12-11

relativelylight 0.7.3, and two console listing orders. **No config key changed and no migration was
added**, so this upgrade is not one-way: 0.4.11 still starts on a database 0.4.12 has run on.

### Upgrading

- Nothing to do.

### Changed

- **relativelylight 0.7.0 → 0.7.3.** A record form's Zone field is now marked required and its
  `<select>` no longer offers a blank choice — which saving always refused anyway.
- **Zones list by origin** in the console: the zone table and every record form's zone `<select>`,
  rather than in creation order.
- **The audit log lists newest first.**

## [0.4.11] — 2026-12-05

relativelylight 0.7, which brings security fixes that reach teleddns, and migrations that no longer
read the live entities. **No config key changed and no migration was added**, so this upgrade is
not one-way: 0.4.10 still starts on a database 0.4.11 has run on.

### Upgrading

- Nothing to do for most hosts.
- **SSO with the default `username_claim: email`:** a token whose `email_verified` is `false` is
  now refused. If your provider doesn't verify addresses (Keycloak with "verify email" off), turn
  verification on, or key accounts on a claim users can't set. A provider that sends no
  `email_verified` at all is unaffected.
- **Users with 2FA on** turn it off or re-enrol with a code from the authenticator or a recovery
  code, no longer with their password. A user who lost the phone signs in with one recovery code
  and uses another to turn 2FA off; one with no codes left needs a manager, as before.

### Security

- **Behind HAProxy, a caller could choose its own client address.** HAProxy's `option forwardfor`
  adds its own `X-Forwarded-For` line after any the caller sent, and the address was read from the
  caller's line. With `trust_proxy: true`, that address is what the lockout, `ip_src_allowed`, the
  audit log and a DDNS update without `myip` use. The last line is read now (relativelylight 0.7),
  which is the entry the README always said was used. Caddy and nginx append to one line and were
  not affected.
- From relativelylight 0.7: a password re-entered between TOTP guesses no longer resets the
  account's lockout count, failures are counted atomically (parallel guesses counted as one), a
  TOTP code can't be spent twice by two simultaneous requests, closing an account ends its
  sessions, and the auth pages are `Cache-Control: no-store`.

### Changed

- **relativelylight 0.6 → 0.7.** HTTP `Basic` credentials no longer exempt a request from the
  library's CSRF check. DDNS, the native API and the Cloudflare facade don't go through that check,
  so a router updating with a username and password is unaffected.
- **The migrations build from a frozen copy of the entities** (`src/migration/frozen.rs`, as of
  0.4.10) instead of the live models, so a later model change can't alter what an earlier step
  does. Same schema: fresh and upgraded databases come out identical to 0.4.10's, on SQLite and
  PostgreSQL.

## [0.4.10] — 2026-12-02

Packaging fixes, before any host installs the package. **No code, config key or migration changed.**

### Upgrading

- Nothing to do for a host that has not installed the package (none had). One that installed 0.4.8
  or 0.4.9 and keeps its database in `/var/lib/teleddns`: stop the service, move the database to
  `/var/lib/teleddns-server/` and update `db_dsn`, then upgrade. The unit no longer lets the
  service write to the old directory.

### Changed

- **State directory is `/var/lib/teleddns-server`**, named after the package as Debian does, and as
  the original deployment runbook had it — so hosts set up from that keep their database where it
  is. It was `/var/lib/teleddns` in 0.4.8 and 0.4.9. The unit, the backup in `preinst`, the README,
  the sample config and the CI test now all say the same.
- **The sample config is `/usr/share/teleddns-server/teleddns-server.sample.yaml`.** Under
  `/usr/share/doc` it was silently missing on minimized Ubuntu images (containers, minimal cloud
  images), which tell dpkg to skip that tree.
- README §3 shows the packaged unit for a hand-built install, rather than an older one of its own,
  and CI fails if the two drift apart.

## [0.4.9] — 2026-12-02

Dependency security fixes, and one migration step made independent of a library module that
relativelylight 0.7 removes. **No config key changed and no migration was added**, so this upgrade
is not one-way: 0.4.8 still starts on a database 0.4.9 has run on.

### Upgrading

- Nothing to do.
- Building from source now needs **Rust 1.94** (was declared 1.89, which `Cargo.lock` had already
  outgrown: sea-orm 2.0.4 and sqlx 0.9 require 1.94).

### Security

- Dependency updates for four advisories `cargo audit` reported: **the bundled SQLite**
  (`libsqlite3-sys` 0.37 → 0.40, RUSTSEC-2026-0459), `url` 2.5.9 (RUSTSEC-2026-0592), `cookie`
  0.18.3 (RUSTSEC-2026-0594) and `curve25519-dalek` 5.1.0 (RUSTSEC-2026-0620).

### Changed

- **`m0010` no longer calls `relativelylight::auth::upgrade`**, which 0.7 removes; it carries the
  six column definitions and the `passkey_handle` index itself. Same statements: a pre-0.5 database
  upgraded by 0.4.9 ends up with exactly the schema 0.4.8 gives it, and a database where `m0010`
  has already run is not touched.

## [0.4.8] — 2026-12-02

Packaging only: the first release published as a `.deb`. **No code changed since 0.4.7** — no config
key or migration changed, so this upgrade is not one-way.

### Upgrading

- A host on a hand-built binary moves to the package once: stop and disable the service, remove
  `/etc/systemd/system/teleddns-server.service` (it would override the packaged unit and start the
  old binary) and `/usr/local/bin/teleddns-server`, `systemctl daemon-reload`, then `apt install
  teleddns-server` and `systemctl enable --now teleddns-server`. Make `db_dsn` an absolute path
  first: the packaged unit runs in `/var/lib/teleddns`, so a relative one resolves there now.
- No config key was added, renamed or removed.

### Added

- **Debian/Ubuntu packages**, published to https://apt.telephant.eu/teleddns/ (the teleddns client's
  repository) for amd64 and arm64 on `trixie`, `noble` and `resolute`. A `vX.Y.Z` tag builds, tests
  and publishes them (`.github/workflows/release.yml`). The package depends on `knot`, ships the
  systemd unit, and **backs the SQLite database up before every install and upgrade** — an upgrade
  restarts the service, which runs any new migration. README, "Production deployment".
- **CI** on every push and pull request: clippy, tests, an MSRV build and `cargo audit`.

## [0.4.7] — 2026-12-02

relativelylight 0.6 underneath, and a cleanup pass. **No config key changed and no migration was
added**, so this upgrade is not one-way: the 0.4.6 binary still starts on a database 0.4.7 has run
on.

### Upgrading

- Nothing to do. No config key was added, renamed or removed, and the schema is unchanged (neither
  teleddns nor relativelylight 0.6 adds a migration), so rolling back is installing 0.4.6 again.

### Changed

- **relativelylight 0.6** (was 0.5.0). What an operator or user notices:
  - **A console save the database refuses** (a zone origin or group name that already exists, say)
    reopens the form with the input kept and a message under the field, answered `422`. It was a
    bare `409` error page.
  - **Profile cards keep their place.** Confirming with an SSO provider or creating an API key no
    longer moves cards between the two columns.
  - **A refused new password no longer spends the confirmation**: the TOTP code or provider
    confirmation still works for the corrected submit, on `/profile` and on a manager's reset.
  - **An SSO "Confirm with …" after a refused submit returns to a page that loads** (was a `405`).
  - A row label that cannot be computed now stops the server at startup, naming the table, instead
    of failing the first console page that shows it.
- **Deleting a zone through the API lets the database remove its records**, as the console already
  did (every record table cascades from its zone since `m0009`). Each record is still audited
  separately. A zone delete that fails is now reported as a `500`; it used to be ignored and
  answered `200`.
- **DDNS checks the caller's grant once per hostname** instead of once per address family. A request
  for a name the caller may not update is logged once (`result = "notyours"`), where a dual-stack
  update logged it twice.
- Internal cleanup with no visible effect: the native API and the CF facade share one record
  permission check and one zone lookup; the A and AAAA update paths in DDNS are one; the audit sink
  writes its delete rows through one path. AGENTS.md describes relativelylight as it is now rather
  than release by release.

## [0.4.6] — 2026-11-22

relativelylight 0.5 underneath: API keys, the accounts tables and the timezone picker are now the
library's, the profile page is a grid of cards, and every page carries one navbar with the zone and
an account menu. **This upgrade is one-way and removes a config key** — read "Upgrading".

### Upgrading — one config key removed, and the upgrade is one-way

- **`timezones` is gone from the config.** relativelylight 0.5's picker always offers every zone the
  host knows, so there is nothing to configure; `Config` refuses unknown keys, so **delete the
  line** or the server will not start. A zone a user already chose is kept (same cookie).
- **Migration `m0010` renames the `api_key` table to `auth_api_key`** (relativelylight's) and adds
  the library's new auth columns and tables. Every existing key keeps working — the stored hash is
  the same — but the previous binary will not start on the migrated database. Rolling back means
  renaming the table back, deleting the `m0010_relativelylight_0_5` row from `seaql_migrations`, and
  leaving the added columns in place (the old binary ignores them).
- **Rust 1.89 or newer** to build (relativelylight 0.5's MSRV).

### Changed

- **relativelylight 0.5** (was 0.4.3). What an operator or user notices:
  - **API keys are the library's.** The `/profile` card looks much the same, but minting a key now
    asks for your password (or a 2FA code) first, and the keys gain a "Created" date (`0` / 1970
    for keys minted before the upgrade: the old table never recorded it). Mints and revokes are
    audited as `auth-profile` on `auth_api_key/{id}` (was `keys` on `api_key/{id}`). The console's
    API-keys table can no longer create a key — one made there had no raw value anyone could see.
  - **Console sign-ins are audited** (`auth-login`).
  - **A password set for someone else** — in the console's user form, or by a manager's reset —
    asks its owner to choose their own: they land on `/profile` with a notice after signing in, and
    a "change your password" badge sits by their name until they do. `admin reset-password` and
    the first-start seed don't flag.
  - **The console's user form sets an account's first password only.** Every later change is the
    account's credentials page (`/profile/{id}`), which also signs the account out; it is now
    reached from the user's **id** in the Users table (was: View).
  - **SSO accounts confirm at their provider** before a sensitive change (a manager's reset, adding
    a 2FA factor, minting a key), where they used to pass unchallenged. SSO accounts may also enrol
    TOTP.
  - **The profile page is a grid of cards** (two columns on a wide screen); the display timezone is
    one of them, with a searchable list of every zone, and a first visit takes the browser's own
    zone. Every page names its zone in the navbar ("TZ: …", linking to that card), and the username
    opens a small menu with Profile and Log out, as in climb.
  - **Console dialogs are real modals** (focus inside, Esc closes; a changed form asks before
    discarding), and pages cross-fade. Without JavaScript they work as before.
  - **Search finds more** — numbers, dates and the zone column by its name — and the audit log has
    a from/to date filter on its timestamp.
  - Fixes from the library, among them: a lockout that ran out counts again
    (before, an account locked once had no limit until the next prune), and break-glass now clears
    recovery codes too.
- **relativelylight 0.4.3** (was 0.4.0). A database failure during console sign-in is now logged (one `ERROR`
  line naming the step and the client address) instead of vanishing. The visitor still sees
  `401 Invalid username or password`, and the attempt no longer counts towards a lockout — before,
  an outage looked exactly like a wrong password and locked accounts out. 0.4.1's breaking changes
  (blob storage removed, `WriteEvent::version`, `Table::fixed_filter`) touch nothing teleddns uses.
  0.4.2 fixes the profile page dropping the API-keys card right after disabling 2FA (or when
  recovery codes could not be created at enrolment): it rendered the password form alone.
  0.4.3 stops Firefox restoring a stale choice into the timezone picker on reload.
- **The timezone picker moved from the navbar to `/profile`**, as the "Display timezone" card: it is
  a personal setting. It still sets the same cookie, so a zone chosen before the upgrade is kept.
- **The profile pages have the console's navbar** — `/profile`, 2FA enrolment and an admin's
  `/profile/{id}`. Dashboard and Console appear for admins only; any other account sees only its
  zone and its account menu. The "Back to the dashboard" link under the card is gone.
- **A user's id in the console opens that user's reset page** (`/profile/{id}`): a password
  reset that signs them out everywhere, and turning off a lost 2FA — the latter impossible from
  the console before, whose user form hides the 2FA columns. The edit form's password field now
  says so: setting a password there does not end the user's sessions.
- **The API-keys card on `/profile` shows dates.** "Expires" and "Last used" were raw Unix seconds;
  they are now `YYYY-MM-DD HH:MM` in the display timezone, named under the table.
- **Security updates (lockfile).** `rustls` 0.23.42 → 0.23.46, `rustls-webpki`, `webpki-roots`,
  `crypto-bigint`, `event-listener` and `tokio` move past their RustSec advisories, and `quinn-proto`
  and `rkyv` leave the tree. This was a general `cargo update` within the declared ranges, so
  nothing to do on upgrade.
- **`prometheus` 0.14** (was 0.13), which drops `protobuf` 2.x (RUSTSEC uncontrolled recursion).
  `/metrics` output is unchanged.
- **`yaml_serde` replaces `serde_yaml`** for the config file. `serde_yaml` is archived and pulled in
  the unmaintained `unsafe-libyaml`; `yaml_serde` is the same crate, continued by the YAML
  organization. Config files parse as before.
- **`askama` 0.16** (was 0.13), built without its `config` feature, which drops the unmaintained
  `basic-toml` (RUSTSEC-2026-0374). relativelylight 0.4.2 made askama private to the library, so the
  two no longer have to match. `axum-extra` 0.12, `sha2` 0.11 and `base64` 0.23 follow the library,
  so the build carries one copy of each. Templates and output are unchanged.
- **`cargo audit` is clean.** The one remaining advisory, `rsa` (RUSTSEC-2023-0071, the Marvin
  attack), is ignored in `.cargo/audit.toml` with the reason: it arrives via `openidconnect` for SSO,
  which only *verifies* ID-token signatures with a public key, and teleddns holds no RSA private key
  for the timing attack to recover. No fixed `rsa` release exists yet.
- **Build:** `sea-bae` 0.2.2 (via SeaORM's macros) no longer pulls in `proc-macro-error2`, which
  re-exported the compiler's private `proc_macro` crate and drew a future-incompatibility warning on
  every build (rust-lang/rust#127909). Lockfile only; nothing to do on upgrade.

## [0.4.5] — 2026-10-29

relativelylight 0.4.0 and SeaORM 2.0 underneath; the console and the APIs behave as before.

### Upgrading — nothing required, and rollback still works

No config key changed and **no migration was added**, so this is the first upgrade in a while that
is not one-way: the 0.4.4 binary starts on a database this version has run on (verified on SQLite).
A *freshly created* database differs cosmetically from one 0.4.4 created: on SQLite its 64-bit
columns are declared `integer` rather than `bigint` (the same storage), and on PostgreSQL its `id`
columns are `GENERATED BY DEFAULT AS IDENTITY` rather than `serial` (the same behaviour). Upgraded
databases keep their original shape; both kinds work, and were tested on both engines.

Two behaviour changes come from the library, both in the console's CSV import:

- **Text cells are taken as written, no longer trimmed.** Every DNS field is validated, so a cell
  with a stray space (`" 192.0.2.1"`) is now rejected with an error beside the row instead of being
  quietly cleaned up. Trim the file.
- **A blank cell in a nullable number column clears it** (was: left unchanged) — the same thing a
  blank form input does.

### Changed

- **A self-service password change is audited with its actor.** The change rotates the session
  before the library reports it, so the row used to name `-`; it now names the user.
- **The timezone picker's redirect also refuses `/\…`**, which some browsers treat as `//…` — the
  route now uses the library's `TzPicker::submitted` instead of its own check.
- A relation field (the zone on a record form) is a `<select>` up to 50 options, and past that still
  a `<select>` — the typed-id text box a large zone list used to fall back to is gone.

## [0.4.4] — 2026-09-29

The console is rewritten as a plain server-rendered multi-page app, DNSSEC signing becomes a
per-zone decision, and a family of foreign keys that could block a delete — or leave rows behind —
are made to cascade.

### ⚠ Upgrading — one required edit, and one thing to know

**Rename one config key before starting 0.4.4**, or it will refuse to boot:

```yaml
knot_template: "master"           # ← up to 0.4.3
default_knot_template: "master"   # ← 0.4.4
```

A one-line edit, and a one-line change to a deployment script — which is why this is a patch release
and not a minor one. It is called out here rather than encoded in the version.

`Config` is `deny_unknown_fields`, so the old key is a hard startup error rather than a line that is
silently ignored — which is the point of renaming rather than aliasing it. A stale key that kept
working while doing nothing would put every zone on the wrong Knot template.

**The upgrade is one-way.** Migrations `m0006`–`m0009` run once at startup; afterwards the previous
binary will not start (`sea-orm-migration` reports "Migration file of version '…' is missing").
Rolling back means deleting that row from `seaql_migrations` by hand, and undoing what it did. This
has been true of every migration this project has shipped and is only now written down. **Back the
database up before the first start.**

Nothing else needs operator action. Existing config files are otherwise unchanged, every database
migrates in place with its rows intact, and sessions and API keys keep working.

### Breaking

- **`knot_template` → `default_knot_template`** (above), plus a new optional `knot_templates`
  allow-list.
- **`/` is now the dashboard**; the console moved to `/admin/{entity}` (`/admin` redirects). Update
  bookmarks and any runbook that links to it.
- **The console's JSON API under `/admin/api` is gone**, along with its entries in
  `/openapi.json`. It existed only to feed the JavaScript this release deletes and was never a
  documented contract. The three APIs teleddns actually publishes — native, Cloudflare facade,
  DDNS — are unchanged.

### Added

- **A dashboard at `/`**, Superadmin-only, refreshing itself every 30 s in place. Update activity as
  a Chart.js line chart (data baked into the page — no JSON endpoint) plus per-surface totals over
  six windows; a zones panel with each zone's database serial against the serial the backend is
  actually answering with, its record count, queued pushes and why it is waiting (`queued`,
  `retrying`, `pushing`, `failed`); and the backend and sync-worker state. Timestamps show both
  absolute (in the chosen timezone) and relative.
- **Per-zone Knot templates.** A zone's `template` field decides which `knot.conf` template it is
  declared under, `default_knot_template` applies when it names none, and `knot_templates` is an
  optional allow-list that turns the console field into a `<select>`, makes the API reject anything
  else, and defines which templates orphan-pruning treats as ours. **This is the mechanism behind
  per-zone DNSSEC signing** — see `DNSSEC.md`, rewritten around it.
- **Timezones.** A navbar picker (offered zones from the new `timezones` config key) sets a cookie
  and the *server* formats every timestamp with it — table cells, datetime inputs and CSV exports
  alike, so an export matches what is on screen.
- **`log_access: false`** drops the per-request log line, for a deployment behind a reverse proxy
  that already logs accesses. The middleware is then not installed at all.
- **The audit log names its own vocabulary** in the console, and every write path is covered
  including those with no request behind them (`admin import`, `admin reset-password`, the
  first-start seed, the retention prune).

### Fixed

- **Deleting records in the console did nothing to DNS.** No serial bump and no push, so the backend
  went on answering with records the console said were gone — and because the serial never moved,
  even a later re-push would have left every secondary on the old copy. All three delete controls
  were affected. The native API, CF facade and DDNS were never affected.
- **A bulk delete audited only that *something* had gone.** "Delete selected" and "delete all
  matching" wrote a single row naming the table, with no key and no prior state. Each removed record
  now gets its own row, carrying what it was.
- **Deleting a user could fail outright**, with a `409` and no way forward, if they belonged to any
  group or held any API key; the same for deleting a group or zone named in a grant. And a deleted
  account left its sessions and recovery-code hashes behind — credential-shaped rows owned by
  nobody. Every dependent foreign key now cascades (`m0008`).
- **Deleting a zone now takes its records** (`m0009`). The API always meant this and deleted them by
  hand; the console could not delete a zone at all while it held any. Both surfaces now agree, and
  the deletion audits every record it destroyed rather than only the zone.
- **A warning read "the sync worker has not ticked for 21s ago."**
- **The audit `source` column's help rendered nowhere** — a field description only appears on a
  form, and that table is read-only.

### Changed

- **Built on `relativelylight` 0.3.2** (from 0.2.0). The console is now server-rendered HTML: a
  `GET` renders and a `POST` on the same path writes, answering `303`. The whole view — page, sort,
  search, zone filter, the open create/edit dialog — lives in the URL, so every screen is a
  bookmarkable link and a chosen zone follows you across all fifteen record tables. Reads are gated
  at the handler rather than by hiding buttons.
- **No JavaScript framework and no build step.** Alpine and Bootstrap's JS bundle are gone; what
  remains is a light/dark toggle and Chart.js on the dashboard, pinned and integrity-checked.
  An admin page went from ~520 KB to ~15 KB.
- **`utoipa` dropped**; `/openapi.json` is hand-written and describes exactly the three published
  APIs.
- **Logs go to stdout** (they always did; the README said stderr).
