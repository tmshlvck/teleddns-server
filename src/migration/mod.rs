//! Versioned schema migrations (`sea-orm-migration`), embedded in the binary and run at startup via
//! [`Migrator::up`]. Migrations are applied once and recorded in a `seaql_migrations` table, so
//! restarts and upgrades are safe.
//!
//! `m0001_init` creates the relativelylight `auth` tables plus every app-owned table, in FK-safe
//! order (referenced tables first), from the **frozen** entity copies in [`frozen`] — a
//! "time capsule", not the live `crate::model`. Every later step that builds a table from an entity
//! (`m0002`, `m0005`, `m0009`, `m0010`) uses the same copies. So each step builds the same thing
//! forever, and a later step can assume exactly the schema the steps before it left: a step that
//! adds a column simply adds it. (Through 0.4.10 the steps read the live entities, which is why
//! `m0003`–`m0010` each guard with `has_column` — on a fresh database `m0001` had already built what
//! they add. Those guards are history now and stay as they are.)
//!
//! Schema changes go in *new* migration structs appended to [`Migrator::migrations`] — never edit a
//! migration that has shipped, and never edit [`frozen`]. The `tests` module checks both halves of
//! that: what `m0001` builds on SQLite is pinned statement for statement, and the fully migrated
//! schema must match what the live entities would build (so a model change without its migration
//! fails).

use sea_orm_migration::prelude::*;

mod frozen;

pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m0001_init::Migration),
            Box::new(m0002_lockout::Migration),
            Box::new(m0003_drop_api_key_level::Migration),
            Box::new(m0004_lowercase_names::Migration),
            Box::new(m0005_session_clocks_and_recovery::Migration),
            Box::new(m0006_audit_ts_index::Migration),
            Box::new(m0007_zone_template::Migration),
            Box::new(m0008_auth_cascades::Migration),
            Box::new(m0009_rr_zone_cascade::Migration),
            Box::new(m0010_relativelylight_0_5::Migration),
        ]
    }
}

mod m0001_init {
    use sea_orm::Schema;
    use sea_orm_migration::prelude::*;

    pub struct Migration;

    // Explicit, stable name (DeriveMigrationName picks up "mod" from mod.rs).
    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m0001_init"
        }
    }

    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, m: &SchemaManager) -> Result<(), DbErr> {
            let backend = m.get_database_backend();

            // Everything below comes from the frozen copies in `frozen`, never from
            // `crate::model` or the library: this step must build the same tables for as long as it
            // exists. Frozen after 0.4.10; the copies are the entities as they stood then, so a
            // database built before the freeze and one built after are the same.
            use super::frozen::{
                audit, auth, idempotency, rr, rr_role, sync_task, zone, zone_role,
            };
            let schema = Schema::new(backend);
            macro_rules! create {
                ($($ent:expr),* $(,)?) => {{
                    $( m.create_table(schema.create_table_from_entity($ent)).await?; )*
                }};
            }

            // relativelylight 0.6.0's auth tables, in the order its `auth::table_create_statements`
            // listed them (users, groups, sessions, lockout counters, recovery codes, API keys,
            // passkeys).
            create!(
                auth::user::Entity,
                auth::group::Entity,
                auth::user_group::Entity,
                auth::session::Entity,
                auth::username_lockout::Entity,
                auth::ip_lockout::Entity,
                auth::totp_recovery::Entity,
                auth::api_key::Entity,
                auth::passkey::Entity,
                auth::webauthn_challenge::Entity,
            );

            // App tables, referenced-first: zone before rr_*; auth (above) before the grant tables.
            // (`api_key` was ours until relativelylight 0.5 took the keys over — `m0010`.)
            create!(zone::Entity);
            create!(
                rr::a::Entity, rr::aaaa::Entity, rr::ns::Entity, rr::ptr::Entity, rr::cname::Entity,
                rr::txt::Entity, rr::mx::Entity, rr::srv::Entity, rr::caa::Entity, rr::sshfp::Entity,
                rr::tlsa::Entity, rr::dnskey::Entity, rr::ds::Entity, rr::naptr::Entity,
            );
            create!(
                zone_role::Entity,
                rr_role::Entity,
                sync_task::Entity,
                idempotency::Entity,
                audit::Entity,
            );

            // Uniqueness for the access grants (enforced in the DB, not just app code):
            // one zone grant per (group, zone); one record grant per (group, zone, label).
            m.create_index(
                Index::create()
                    .name("ux_zone_role_group_zone")
                    .table(Alias::new("zone_role"))
                    .col(Alias::new("group_id"))
                    .col(Alias::new("zone_id"))
                    .unique()
                    .to_owned(),
            )
            .await?;
            m.create_index(
                Index::create()
                    .name("ux_rr_role_group_zone_label")
                    .table(Alias::new("rr_role"))
                    .col(Alias::new("group_id"))
                    .col(Alias::new("zone_id"))
                    .col(Alias::new("label"))
                    .unique()
                    .to_owned(),
            )
            .await?;
            Ok(())
        }

        async fn down(&self, m: &SchemaManager) -> Result<(), DbErr> {
            // Drop dependents before their targets (reverse of `up`).
            for table in [
                "auth_totp_recovery",
                "audit",
                "api_idempotency",
                "sync_task",
                "rr_role",
                "zone_role",
                "api_key",
                "auth_api_key",
                "auth_webauthn_challenge",
                "auth_passkey",
                "rr_naptr",
                "rr_ds",
                "rr_dnskey",
                "rr_tlsa",
                "rr_sshfp",
                "rr_caa",
                "rr_srv",
                "rr_mx",
                "rr_txt",
                "rr_cname",
                "rr_ptr",
                "rr_ns",
                "rr_aaaa",
                "rr_a",
                "zone",
                "auth_session",
                "auth_user_group",
                "auth_group",
                "auth_user",
            ] {
                m.drop_table(Table::drop().table(Alias::new(table)).if_exists().to_owned()).await?;
            }
            Ok(())
        }
    }
}

/// The relativelylight lockout tables (`auth_username_lockout`, `auth_ip_lockout`), added when the
/// brute-force brake moved from a process-local map into the database (PRD §3.6). A *fresh* database
/// already has them — `m0001` builds every table `auth::table_create_statements` reports, and that list
/// grew — so this step is `IF NOT EXISTS` and only does work on a DB created before the change.
mod m0002_lockout {
    use sea_orm_migration::prelude::*;

    pub struct Migration;

    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m0002_lockout"
        }
    }

    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, m: &SchemaManager) -> Result<(), DbErr> {
            let backend = m.get_database_backend();
            let schema = sea_orm::Schema::new(backend);
            for mut entity_stmt in [
                // Frozen copies (see `frozen`), not the library's live entities.
                schema.create_table_from_entity(super::frozen::auth::username_lockout::Entity),
                schema.create_table_from_entity(super::frozen::auth::ip_lockout::Entity),
            ] {
                m.create_table(entity_stmt.if_not_exists().to_owned()).await?;
            }
            Ok(())
        }

        async fn down(&self, m: &SchemaManager) -> Result<(), DbErr> {
            for table in ["auth_ip_lockout", "auth_username_lockout"] {
                m.drop_table(Table::drop().table(Alias::new(table)).if_exists().to_owned()).await?;
            }
            Ok(())
        }
    }
}

/// Drop `api_key.level`. The level was a *ceiling* on what a key could do relative to its owner, and
/// it went away with the L1/L2/L3 ladder, now the named roles of PRD §3: a key simply authenticates
/// as its owner, and
/// narrowing a device means giving the device its own account with its own grant. A fresh database
/// never had the column — `m0001` builds `api_key` from the current entity — so this only does work on
/// a database created before the change.
mod m0003_drop_api_key_level {
    use sea_orm_migration::prelude::*;

    pub struct Migration;

    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m0003_drop_api_key_level"
        }
    }

    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, m: &SchemaManager) -> Result<(), DbErr> {
            if !m.has_column("api_key", "level").await? {
                return Ok(());
            }
            m.alter_table(
                Table::alter().table(Alias::new("api_key")).drop_column(Alias::new("level")).to_owned(),
            )
            .await
        }

        async fn down(&self, m: &SchemaManager) -> Result<(), DbErr> {
            if m.has_column("api_key", "level").await? {
                return Ok(());
            }
            m.alter_table(
                Table::alter()
                    .table(Alias::new("api_key"))
                    .add_column(ColumnDef::new(Alias::new("level")).integer().not_null().default(3))
                    .to_owned(),
            )
            .await
        }
    }
}

/// Canonicalize stored names to lower case. DNS is case-insensitive (RFC 4343), but our lookups are
/// exact string matches and a request always resolves to a lower-cased name — so a zone `Example.com.`
/// was never found, a `WWW` record was a second row beside `www`, and a `Thermostat` record grant
/// silently authorized nothing. Every write path now canonicalizes (`dns::normalize_label`); this
/// fixes what is already stored.
///
/// The two tables with a uniqueness constraint (`zone.origin`, `rr_role`) are updated only where the
/// lower-cased value is still free, and the step then **fails loudly** if any mixed-case row is left:
/// that means a genuine duplicate pair (`Example.com.` *and* `example.com.`), which only an operator
/// can resolve — silently dropping one would take records with it.
mod m0004_lowercase_names {
    use sea_orm::ConnectionTrait;
    use sea_orm_migration::prelude::*;

    /// Every table with a record `label` column (no uniqueness constraint on them).
    const RR_TABLES: [&str; 14] = [
        "rr_a", "rr_aaaa", "rr_ns", "rr_ptr", "rr_cname", "rr_txt", "rr_mx", "rr_srv", "rr_caa",
        "rr_sshfp", "rr_tlsa", "rr_dnskey", "rr_ds", "rr_naptr",
    ];

    pub struct Migration;

    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m0004_lowercase_names"
        }
    }

    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, m: &SchemaManager) -> Result<(), DbErr> {
            let db = m.get_connection();
            for t in RR_TABLES {
                db.execute_unprepared(&format!(
                    "UPDATE {t} SET label = lower(label) WHERE label <> lower(label)"
                ))
                .await?;
            }
            // Unique on `origin`: skip a row whose lower-cased origin is already taken.
            db.execute_unprepared(
                "UPDATE zone SET origin = lower(origin) WHERE origin <> lower(origin) \
                 AND NOT EXISTS (SELECT 1 FROM zone z2 WHERE z2.origin = lower(zone.origin))",
            )
            .await?;
            // Unique on (group_id, zone_id, label): same treatment.
            db.execute_unprepared(
                "UPDATE rr_role SET label = lower(label) WHERE label <> lower(label) \
                 AND NOT EXISTS (SELECT 1 FROM rr_role r2 WHERE r2.group_id = rr_role.group_id \
                 AND r2.zone_id = rr_role.zone_id AND r2.label = lower(rr_role.label))",
            )
            .await?;
            for (table, column) in [("zone", "origin"), ("rr_role", "label")] {
                let sql = format!("SELECT count(*) AS n FROM {table} WHERE {column} <> lower({column})");
                let left = db
                    .query_one_raw(sea_orm::Statement::from_string(db.get_database_backend(), sql))
                    .await?
                    .map(|r| r.try_get::<i64>("", "n").unwrap_or(0))
                    .unwrap_or(0);
                if left > 0 {
                    return Err(DbErr::Custom(format!(
                        "{left} row(s) in `{table}` differ from their lower-cased `{column}` only by \
                         case, and the lower-cased value is already taken — DNS treats them as the \
                         same name. Merge or delete the duplicates in the admin console, then restart."
                    )));
                }
            }
            Ok(())
        }

        /// Case cannot be restored, and restoring it would only bring the bug back.
        async fn down(&self, _m: &SchemaManager) -> Result<(), DbErr> {
            Ok(())
        }
    }
}

/// The three schema additions relativelylight 0.2.0 makes to the auth tables: the `auth_totp_recovery`
/// table (single-use 2FA recovery codes), `auth_session.last_seen_at` (the idle-session clock) and
/// `auth_user.totp_last_step` (the TOTP replay guard). A *fresh* database already has all three —
/// `m0001` creates every table `auth::table_create_statements` reports, and the columns come from the
/// current entities — so each step here is conditional and does work only on a database created before
/// the upgrade.
///
/// `last_seen_at` is backfilled to **now**, not left at `0`: a zero reads as idle-expired, which would
/// sign every operator out the moment the new binary starts. The safe direction is arguably the other
/// one, but this is a fleet's own console and an upgrade is not a breach — losing every session on a
/// deploy is a worse surprise than carrying a session through it. `totp_last_step` is nullable and
/// means "no code spent yet", which is correct for every existing enrolment.
///
/// **Recovery codes are not backfilled** (deliberately, and there is nothing to backfill them from):
/// an account that enrolled 2FA under an earlier version has none until it generates a set from
/// `/profile`, where the page says so.
mod m0005_session_clocks_and_recovery {
    use sea_orm_migration::prelude::*;

    pub struct Migration;

    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m0005_session_clocks_and_recovery"
        }
    }

    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, m: &SchemaManager) -> Result<(), DbErr> {
            let backend = m.get_database_backend();
            let schema = sea_orm::Schema::new(backend);
            let mut stmt = schema
                .create_table_from_entity(super::frozen::auth::totp_recovery::Entity); // frozen copy
            m.create_table(stmt.if_not_exists().to_owned()).await?;

            if !m.has_column("auth_session", "last_seen_at").await? {
                m.alter_table(
                    Table::alter()
                        .table(Alias::new("auth_session"))
                        .add_column(
                            ColumnDef::new(Alias::new("last_seen_at"))
                                .big_integer()
                                .not_null()
                                .default(0),
                        )
                        .to_owned(),
                )
                .await?;
                // Existing sessions are live, not idle — see the module note above.
                sea_orm::ConnectionTrait::execute_unprepared(
                    m.get_connection(),
                    &format!(
                        "UPDATE auth_session SET last_seen_at = {} WHERE last_seen_at = 0",
                        crate::model::now()
                    ),
                )
                .await?;
            }
            if !m.has_column("auth_user", "totp_last_step").await? {
                m.alter_table(
                    Table::alter()
                        .table(Alias::new("auth_user"))
                        .add_column(ColumnDef::new(Alias::new("totp_last_step")).big_integer().null())
                        .to_owned(),
                )
                .await?;
            }
            Ok(())
        }

        async fn down(&self, m: &SchemaManager) -> Result<(), DbErr> {
            m.drop_table(
                Table::drop().table(Alias::new("auth_totp_recovery")).if_exists().to_owned(),
            )
            .await?;
            for (table, column) in
                [("auth_session", "last_seen_at"), ("auth_user", "totp_last_step")]
            {
                if m.has_column(table, column).await? {
                    m.alter_table(
                        Table::alter()
                            .table(Alias::new(table))
                            .drop_column(Alias::new(column))
                            .to_owned(),
                    )
                    .await?;
                }
            }
            Ok(())
        }
    }
}

/// An index on `audit (ts, source)`. Not a model change — no column, no data rewrite.
///
/// The audit log is append-only and retained a year by default, so it is the biggest table in a
/// busy deployment (a fleet of DDNS clients writes a row per update). Two things scan it by time:
/// `audit::prune` (`DELETE … WHERE ts < ?`) at startup, and the dashboard's activity panel, which
/// asks "how many writes, per surface, since T" six times per page load. Unindexed, each of those
/// is a full scan. `(ts, source)` is leading-column-usable for the plain range, and **covering**
/// for the panel's `WHERE ts >= ? GROUP BY source` — it never touches the row.
mod m0006_audit_ts_index {
    use sea_orm_migration::prelude::*;

    pub struct Migration;

    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m0006_audit_ts_index"
        }
    }

    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, m: &SchemaManager) -> Result<(), DbErr> {
            m.create_index(
                Index::create()
                    .name("ix_audit_ts_source")
                    .table(Alias::new("audit"))
                    .col(Alias::new("ts"))
                    .col(Alias::new("source"))
                    .to_owned(),
            )
            .await
        }

        async fn down(&self, m: &SchemaManager) -> Result<(), DbErr> {
            m.drop_index(Index::drop().name("ix_audit_ts_source").table(Alias::new("audit")).to_owned())
                .await
        }
    }
}

/// `zone.template` — the knot.conf template this zone is declared under, `NULL` meaning "use
/// `default_knot_template`".
///
/// Nullable on purpose: `NULL` is not a missing value here, it is the *answer* "whatever the server
/// says", so a deployment that never sets it keeps behaving exactly as it did when there was one
/// global template. A zone that names a template pins itself to it — which is how a signed zone
/// (under a `dnssec-signing` policy) lives beside unsigned ones on the same Knot.
///
/// **Guarded by `has_column`, and it must be.** `m0001_init` builds its tables from the *live*
/// entity definitions, so the day `zone::Model` gained this field `m0001` started creating it too:
/// on a fresh database the column already exists by the time this step runs, while an existing one
/// still needs it. The same reason `m0003` is guarded — see its note.
mod m0007_zone_template {
    use sea_orm_migration::prelude::*;

    pub struct Migration;

    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m0007_zone_template"
        }
    }

    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, m: &SchemaManager) -> Result<(), DbErr> {
            if m.has_column("zone", "template").await? {
                return Ok(()); // fresh database: m0001_init already built it from the entity
            }
            m.alter_table(
                Table::alter()
                    .table(Alias::new("zone"))
                    .add_column(ColumnDef::new(Alias::new("template")).text().null())
                    .to_owned(),
            )
            .await
        }

        async fn down(&self, m: &SchemaManager) -> Result<(), DbErr> {
            if !m.has_column("zone", "template").await? {
                return Ok(());
            }
            m.alter_table(
                Table::alter()
                    .table(Alias::new("zone"))
                    .drop_column(Alias::new("template"))
                    .to_owned(),
            )
            .await
        }
    }
}

/// Give the auth foreign keys `ON DELETE CASCADE`, so deleting a user takes their sessions,
/// recovery codes and group memberships with them.
///
/// **And teleddns's own tables have the same defect**, which the library release does not touch:
/// `api_key.user_id`, and the `group_id` / `zone_id` of both grant tables, were all `NO ACTION`. An
/// API key is its owner and must die with them; a grant naming a deleted group or zone grants
/// nothing. In every case the rows also *blocked* the deletion, so this is one fix, not two.
///
/// relativelylight 0.3.2 fixed the schema: `auth_session.user_id` and `auth_totp_recovery.user_id`
/// had **no foreign key at all**, so a deleted account left credential-shaped rows owned by nobody,
/// and `auth_user_group` declared its keys with no `ON DELETE` action, so deleting a user who
/// belonged to any group failed outright — surfacing in the console as a `409` with no way forward.
///
/// **Guarded, and it must be** (see `m0007`'s note): `m0001_init` builds the auth tables from the
/// *live* `auth::table_create_statements`, so a database created on 0.3.2 already has the cascades
/// and this step must do nothing. Only one upgraded from an earlier release needs the work.
///
/// **SQLite cannot add a constraint in place** — `ALTER TABLE` only renames and adds columns — so
/// each table is rebuilt: create the new shape under a temporary name, copy every row by explicit
/// column name, drop the original, rename the new one in
/// ([SQLite's own procedure](https://sqlite.org/lang_altertable.html#otheralter)). Two details make
/// that safe here. `sea-orm-migration` runs SQLite migrations **outside** a transaction — it opens
/// one only for PostgreSQL — so `PRAGMA foreign_keys=OFF` actually takes effect, and this step can
/// open a transaction of its own. And the whole thing is one `execute_unprepared` because the pool
/// hands out any connection it likes: `BEGIN` and `COMMIT` issued as separate calls could land on
/// different connections.
///
/// PostgreSQL needs no rebuild, just `ALTER TABLE`, and gets the migrator's own transaction.
mod m0008_auth_cascades {
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
    use sea_orm_migration::prelude::*;

    pub struct Migration;

    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m0008_auth_cascades"
        }
    }

    /// One table's worth of the change.
    struct Table {
        name: &'static str,
        /// How many of its foreign keys cascade once it is correct — the guard compares against this.
        cascades: i64,
        /// The target shape, as a fresh install gets it. Taken verbatim from a database created by
        /// `auth::table_create_statements` on 0.3.2, with the table renamed; regenerate after a
        /// library upgrade with `sqlite3 fresh.sqlite '.schema auth_session'`.
        sqlite_ddl: &'static str,
        /// Copied by **name**, never `SELECT *`: a difference in column order between the old table
        /// and the new one would otherwise shift values quietly into the wrong columns.
        columns: &'static str,
        /// A row that cannot satisfy the new key — its owner was deleted before the upgrade, when
        /// nothing stopped that. It must go first or the copy fails.
        orphans: &'static str,
        /// `(column, referenced table)` per foreign key, for the PostgreSQL path.
        keys: &'static [(&'static str, &'static str)],
        /// Explicit indexes to recreate: `DROP TABLE` takes them with it, and losing a **unique**
        /// index would quietly re-permit the duplicate grants it exists to forbid. Indexes SQLite
        /// creates itself for `PRIMARY KEY` / `UNIQUE` columns come back with the new DDL and are
        /// not listed here.
        indexes: &'static [&'static str],
    }

    const TABLES: [Table; 6] = [
        Table {
            name: "auth_session",
            cascades: 1,
            sqlite_ddl: r#"CREATE TABLE "auth_session__new" ( "id" varchar NOT NULL PRIMARY KEY, "user_id" integer NOT NULL, "expires_at" bigint NOT NULL, "last_seen_at" bigint NOT NULL, "awaiting_totp" boolean NOT NULL, FOREIGN KEY ("user_id") REFERENCES "auth_user" ("id") ON DELETE CASCADE )"#,
            columns: r#""id", "user_id", "expires_at", "last_seen_at", "awaiting_totp""#,
            orphans: "user_id NOT IN (SELECT id FROM auth_user)",
            keys: &[("user_id", "auth_user")],
            indexes: &[],
        },
        Table {
            name: "auth_totp_recovery",
            cascades: 1,
            sqlite_ddl: r#"CREATE TABLE "auth_totp_recovery__new" ( "id" integer NOT NULL PRIMARY KEY AUTOINCREMENT, "user_id" integer NOT NULL, "code_hash" varchar NOT NULL, "created_at" bigint NOT NULL, "used_at" bigint, FOREIGN KEY ("user_id") REFERENCES "auth_user" ("id") ON DELETE CASCADE )"#,
            columns: r#""id", "user_id", "code_hash", "created_at", "used_at""#,
            orphans: "user_id NOT IN (SELECT id FROM auth_user)",
            keys: &[("user_id", "auth_user")],
            indexes: &[],
        },
        Table {
            name: "auth_user_group",
            cascades: 2,
            sqlite_ddl: r#"CREATE TABLE "auth_user_group__new" ( "user_id" integer NOT NULL, "group_id" integer NOT NULL, CONSTRAINT "pk-auth_user_group" PRIMARY KEY ("user_id", "group_id"), FOREIGN KEY ("user_id") REFERENCES "auth_user" ("id") ON DELETE CASCADE, FOREIGN KEY ("group_id") REFERENCES "auth_group" ("id") ON DELETE CASCADE )"#,
            columns: r#""user_id", "group_id""#,
            orphans: "user_id NOT IN (SELECT id FROM auth_user) OR group_id NOT IN (SELECT id FROM auth_group)",
            keys: &[("user_id", "auth_user"), ("group_id", "auth_group")],
            indexes: &[],
        },
        // --- teleddns's own tables, the same defect in our schema ---
        Table {
            name: "api_key",
            cascades: 1,
            sqlite_ddl: r#"CREATE TABLE "api_key__new" ( "id" integer NOT NULL PRIMARY KEY AUTOINCREMENT, "user_id" integer NOT NULL, "name" varchar NOT NULL, "hashed_key" varchar NOT NULL UNIQUE, "prefix" varchar NOT NULL, "expires_at" bigint, "last_used_at" bigint, "disabled" boolean NOT NULL, FOREIGN KEY ("user_id") REFERENCES "auth_user" ("id") ON DELETE CASCADE )"#,
            columns: r#""id", "user_id", "name", "hashed_key", "prefix", "expires_at", "last_used_at", "disabled""#,
            orphans: "user_id NOT IN (SELECT id FROM auth_user)",
            keys: &[("user_id", "auth_user")],
            indexes: &[],
        },
        Table {
            name: "zone_role",
            cascades: 2,
            sqlite_ddl: r#"CREATE TABLE "zone_role__new" ( "id" integer NOT NULL PRIMARY KEY AUTOINCREMENT, "group_id" integer NOT NULL, "zone_id" integer NOT NULL, FOREIGN KEY ("group_id") REFERENCES "auth_group" ("id") ON DELETE CASCADE, FOREIGN KEY ("zone_id") REFERENCES "zone" ("id") ON DELETE CASCADE )"#,
            columns: r#""id", "group_id", "zone_id""#,
            orphans: "group_id NOT IN (SELECT id FROM auth_group) OR zone_id NOT IN (SELECT id FROM zone)",
            keys: &[("group_id", "auth_group"), ("zone_id", "zone")],
            indexes: &[
                r#"CREATE UNIQUE INDEX "ux_zone_role_group_zone" ON "zone_role" ("group_id", "zone_id")"#,
            ],
        },
        Table {
            name: "rr_role",
            cascades: 2,
            sqlite_ddl: r#"CREATE TABLE "rr_role__new" ( "id" integer NOT NULL PRIMARY KEY AUTOINCREMENT, "group_id" integer NOT NULL, "zone_id" integer NOT NULL, "label" varchar NOT NULL, FOREIGN KEY ("group_id") REFERENCES "auth_group" ("id") ON DELETE CASCADE, FOREIGN KEY ("zone_id") REFERENCES "zone" ("id") ON DELETE CASCADE )"#,
            columns: r#""id", "group_id", "zone_id", "label""#,
            orphans: "group_id NOT IN (SELECT id FROM auth_group) OR zone_id NOT IN (SELECT id FROM zone)",
            keys: &[("group_id", "auth_group"), ("zone_id", "zone")],
            indexes: &[
                r#"CREATE UNIQUE INDEX "ux_rr_role_group_zone_label" ON "rr_role" ("group_id", "zone_id", "label")"#,
            ],
        },
    ];

    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, m: &SchemaManager) -> Result<(), DbErr> {
            match m.get_database_backend() {
                DatabaseBackend::Sqlite => sqlite_up(m).await,
                DatabaseBackend::Postgres => postgres_up(m).await,
                // The app builds with sqlx-sqlite + sqlx-postgres only; nothing else can get here
                // (and SeaORM 2 marks the enum `#[non_exhaustive]`, so this arm is also the MySQL one).
                _ => Ok(()),
            }
        }

        /// **Deliberately empty.** Reversing this would put back foreign keys that permit
        /// credential-shaped rows to outlive their owner, and the orphans the `up` deleted are gone
        /// either way — a `down` that restored the constraint but not the data would be a worse lie
        /// than no `down` at all. `m0004` (lower-casing names) is irreversible for the same reason.
        async fn down(&self, _m: &SchemaManager) -> Result<(), DbErr> {
            Ok(())
        }
    }

    /// How many of `table`'s foreign keys already cascade on delete.
    async fn cascading(m: &SchemaManager<'_>, table: &str) -> Result<i64, DbErr> {
        let db = m.get_connection();
        let sql = match m.get_database_backend() {
            DatabaseBackend::Sqlite => format!(
                r#"SELECT count(*) AS n FROM pragma_foreign_key_list('{table}') WHERE "on_delete" = 'CASCADE'"#
            ),
            // confdeltype 'c' is ON DELETE CASCADE.
            _ => format!(
                "SELECT count(*)::bigint AS n FROM pg_constraint \
                 WHERE conrelid = '{table}'::regclass AND contype = 'f' AND confdeltype = 'c'"
            ),
        };
        let row = db
            .query_one_raw(Statement::from_string(m.get_database_backend(), sql))
            .await?
            .ok_or_else(|| DbErr::Custom(format!("{table}: could not read its foreign keys")))?;
        row.try_get("", "n")
    }

    /// Rows that would violate the new key — counted so the deletion is announced, not silent.
    async fn orphan_count(m: &SchemaManager<'_>, t: &Table) -> Result<i64, DbErr> {
        let db = m.get_connection();
        let sql = format!(
            r#"SELECT count(*) AS n FROM "{}" WHERE {}"#,
            t.name, t.orphans
        );
        let row = db
            .query_one_raw(Statement::from_string(m.get_database_backend(), sql))
            .await?
            .ok_or_else(|| DbErr::Custom(format!("{}: could not count orphans", t.name)))?;
        row.try_get::<i64>("", "n")
    }

    /// Which tables still need the work, skipping any this database already has right.
    async fn todo(m: &SchemaManager<'_>) -> Result<Vec<&'static Table>, DbErr> {
        let mut out = Vec::new();
        for t in TABLES.iter() {
            if !m.has_table(t.name).await? {
                continue; // an earlier migration creates them all; belt and braces
            }
            if cascading(m, t.name).await? != t.cascades {
                out.push(t);
            }
        }
        Ok(out)
    }

    async fn sqlite_up(m: &SchemaManager<'_>) -> Result<(), DbErr> {
        let work = todo(m).await?;
        if work.is_empty() {
            return Ok(()); // a fresh database: m0001_init already built the cascading shape
        }

        // One string, one `execute_unprepared`, therefore one connection: the pool would happily
        // hand `BEGIN` and `COMMIT` to different ones. `PRAGMA foreign_keys` is a no-op inside a
        // transaction, so it sits outside — which only works because sea-orm-migration does not
        // wrap SQLite migrations in one.
        let mut sql = String::from("PRAGMA foreign_keys=OFF;\nBEGIN;\n");
        for t in &work {
            let n = orphan_count(m, t).await?;
            if n > 0 {
                tracing::warn!(
                    table = t.name,
                    rows = n,
                    "m0008: deleting rows whose owner was deleted before the upgrade — they cannot \
                     satisfy the new foreign key"
                );
                sql.push_str(&format!("DELETE FROM \"{}\" WHERE {};\n", t.name, t.orphans));
            }
            sql.push_str(&format!("DROP TABLE IF EXISTS \"{}__new\";\n", t.name));
            sql.push_str(t.sqlite_ddl);
            sql.push_str(";\n");
            sql.push_str(&format!(
                "INSERT INTO \"{0}__new\" ({1}) SELECT {1} FROM \"{0}\";\n",
                t.name, t.columns
            ));
            sql.push_str(&format!("DROP TABLE \"{0}\";\n", t.name));
            sql.push_str(&format!("ALTER TABLE \"{0}__new\" RENAME TO \"{0}\";\n", t.name));
            // The DROP took the table's explicit indexes with it. A missing unique index would not
            // fail anything here — it would quietly start permitting the duplicates it forbids.
            for idx in t.indexes {
                sql.push_str(idx);
                sql.push_str(";\n");
            }
        }
        sql.push_str("COMMIT;\nPRAGMA foreign_keys=ON;\n");

        m.get_connection().execute_unprepared(&sql).await?;

        // Prove it, rather than assume the DDL said what was meant.
        for t in &work {
            let got = cascading(m, t.name).await?;
            if got != t.cascades {
                return Err(DbErr::Custom(format!(
                    "{}: rebuilt but has {got} cascading foreign keys, expected {}",
                    t.name, t.cascades
                )));
            }
            for idx in t.indexes {
                // `CREATE UNIQUE INDEX "name" ON …` — the name is the second quoted token.
                let name = idx.split('"').nth(1).unwrap_or_default();
                if !m.has_index(t.name, name).await? {
                    return Err(DbErr::Custom(format!(
                        "{}: index {name} did not survive the rebuild",
                        t.name
                    )));
                }
            }
            tracing::info!(table = t.name, cascades = got, "m0008: rebuilt with cascading keys");
        }
        Ok(())
    }

    async fn postgres_up(m: &SchemaManager<'_>) -> Result<(), DbErr> {
        let work = todo(m).await?;
        if work.is_empty() {
            return Ok(());
        }
        let db = m.get_connection();
        let backend = m.get_database_backend();
        for t in &work {
            let n = orphan_count(m, t).await?;
            if n > 0 {
                tracing::warn!(table = t.name, rows = n, "m0008: deleting pre-upgrade orphans");
                db.execute_unprepared(&format!("DELETE FROM \"{}\" WHERE {}", t.name, t.orphans))
                    .await?;
            }
            // Drop whatever foreign keys the table has — 0.3.1 gave `auth_user_group` two without
            // an ON DELETE action and the other two tables none — then add them back cascading.
            // Dropping by looked-up name rather than a guessed one: the originals are generated.
            let existing = db
                .query_all_raw(Statement::from_string(
                    backend,
                    format!(
                        "SELECT conname FROM pg_constraint \
                         WHERE conrelid = '{}'::regclass AND contype = 'f'",
                        t.name
                    ),
                ))
                .await?;
            for row in existing {
                let name: String = row.try_get("", "conname")?;
                db.execute_unprepared(&format!(
                    "ALTER TABLE \"{}\" DROP CONSTRAINT \"{name}\"",
                    t.name
                ))
                .await?;
            }
            for (column, target) in t.keys {
                db.execute_unprepared(&format!(
                    "ALTER TABLE \"{0}\" ADD CONSTRAINT \"fk-{0}-{column}\" \
                     FOREIGN KEY (\"{column}\") REFERENCES \"{target}\" (\"id\") ON DELETE CASCADE",
                    t.name
                ))
                .await?;
            }
            tracing::info!(table = t.name, "m0008: foreign keys replaced with cascading ones");
        }
        Ok(())
    }
}

/// Give every record table's `zone_id` `ON DELETE CASCADE`, so deleting a zone takes its records.
///
/// `api::zones::delete` has always done this by hand — "Delete all RRs of the zone across types,
/// then the zone" — while the console could not delete a zone at all if it still held records: the
/// constraint refused it, surfacing as a `409`. Two surfaces, two meanings of "delete a zone". The
/// schema now says what the API already did, and both agree.
///
/// Nothing was ever orphaned by the old shape, incidentally — foreign keys *are* enforced at
/// runtime (sqlx enables them per connection), so the delete was refused rather than allowed to
/// leave unreachable rows. What changes is that it now succeeds.
///
/// **The DDL is generated from entities**, not transcribed: fourteen tables with different rdata
/// columns is fourteen chances to mistype one. They are the frozen copies `m0001_init` builds from
/// (`frozen::rr`), so the rebuild is the table `m0001` would create — and stays that, however the live
/// `crate::model::rr` changes later. (Until the freeze this read the live entities.) Same guard, same
/// rebuild and the same one-connection reasoning as [`m0008_auth_cascades`], whose notes apply here in
/// full.
mod m0009_rr_zone_cascade {
    use super::frozen::rr;
    use sea_orm::{ConnectionTrait, DatabaseBackend, EntityTrait, Iterable, Schema, Statement};
    use sea_orm_migration::prelude::*;

    pub struct Migration;

    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m0009_rr_zone_cascade"
        }
    }

    /// A table's name, the `CREATE TABLE "<name>__new"` for its current shape, and its columns —
    /// all read off the entity, so this cannot disagree with what a fresh install gets.
    struct Shape {
        name: String,
        ddl: String,
        columns: String,
    }

    fn shape<E: EntityTrait>(backend: DatabaseBackend, entity: E) -> Shape {
        let name = entity.table_name().to_string();
        let mut stmt = Schema::new(backend).create_table_from_entity(entity);
        stmt.table(Alias::new(format!("{name}__new")));
        let columns = E::Column::iter()
            .map(|c| format!("\"{}\"", c.to_string()))
            .collect::<Vec<_>>()
            .join(", ");
        Shape { name, ddl: backend.build(&stmt).to_string(), columns }
    }

    fn shapes(backend: DatabaseBackend) -> Vec<Shape> {
        vec![
            shape(backend, rr::a::Entity),
            shape(backend, rr::aaaa::Entity),
            shape(backend, rr::ns::Entity),
            shape(backend, rr::ptr::Entity),
            shape(backend, rr::cname::Entity),
            shape(backend, rr::txt::Entity),
            shape(backend, rr::mx::Entity),
            shape(backend, rr::srv::Entity),
            shape(backend, rr::caa::Entity),
            shape(backend, rr::sshfp::Entity),
            shape(backend, rr::tlsa::Entity),
            shape(backend, rr::dnskey::Entity),
            shape(backend, rr::ds::Entity),
            shape(backend, rr::naptr::Entity),
        ]
    }

    /// Whether this table's `zone_id` already cascades.
    async fn cascades(m: &SchemaManager<'_>, table: &str) -> Result<bool, DbErr> {
        let backend = m.get_database_backend();
        let sql = match backend {
            DatabaseBackend::Sqlite => format!(
                r#"SELECT count(*) AS n FROM pragma_foreign_key_list('{table}') WHERE "on_delete" = 'CASCADE'"#
            ),
            _ => format!(
                "SELECT count(*)::bigint AS n FROM pg_constraint \
                 WHERE conrelid = '{table}'::regclass AND contype = 'f' AND confdeltype = 'c'"
            ),
        };
        let row = m
            .get_connection()
            .query_one_raw(Statement::from_string(backend, sql))
            .await?
            .ok_or_else(|| DbErr::Custom(format!("{table}: could not read its foreign keys")))?;
        Ok(row.try_get::<i64>("", "n")? > 0)
    }

    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, m: &SchemaManager) -> Result<(), DbErr> {
            let backend = m.get_database_backend();
            let mut work = Vec::new();
            for s in shapes(backend) {
                if m.has_table(&s.name).await? && !cascades(m, &s.name).await? {
                    work.push(s);
                }
            }
            if work.is_empty() {
                return Ok(()); // fresh database: m0001_init already built the cascading shape
            }

            match backend {
                DatabaseBackend::Sqlite => {
                    // One string, one connection — see m0008. A record whose zone is already gone
                    // could not exist (the old constraint refused the delete), so unlike m0008 there
                    // are no pre-existing orphans to clear; the check costs nothing and says so if
                    // that assumption is ever wrong.
                    let mut sql = String::from("PRAGMA foreign_keys=OFF;\nBEGIN;\n");
                    for s in &work {
                        let orphans = format!(
                            "DELETE FROM \"{}\" WHERE zone_id NOT IN (SELECT id FROM zone);\n",
                            s.name
                        );
                        sql.push_str(&orphans);
                        sql.push_str(&format!("DROP TABLE IF EXISTS \"{}__new\";\n", s.name));
                        sql.push_str(&s.ddl);
                        sql.push_str(";\n");
                        sql.push_str(&format!(
                            "INSERT INTO \"{0}__new\" ({1}) SELECT {1} FROM \"{0}\";\n",
                            s.name, s.columns
                        ));
                        sql.push_str(&format!("DROP TABLE \"{0}\";\n", s.name));
                        sql.push_str(&format!(
                            "ALTER TABLE \"{0}__new\" RENAME TO \"{0}\";\n",
                            s.name
                        ));
                    }
                    sql.push_str("COMMIT;\nPRAGMA foreign_keys=ON;\n");
                    m.get_connection().execute_unprepared(&sql).await?;
                }
                _ => {
                    for s in &work {
                        let db = m.get_connection();
                        db.execute_unprepared(&format!(
                            "DELETE FROM \"{}\" WHERE zone_id NOT IN (SELECT id FROM zone)",
                            s.name
                        ))
                        .await?;
                        let existing = db
                            .query_all_raw(Statement::from_string(
                                backend,
                                format!(
                                    "SELECT conname FROM pg_constraint \
                                     WHERE conrelid = '{}'::regclass AND contype = 'f'",
                                    s.name
                                ),
                            ))
                            .await?;
                        for row in existing {
                            let name: String = row.try_get("", "conname")?;
                            db.execute_unprepared(&format!(
                                "ALTER TABLE \"{}\" DROP CONSTRAINT \"{name}\"",
                                s.name
                            ))
                            .await?;
                        }
                        db.execute_unprepared(&format!(
                            "ALTER TABLE \"{0}\" ADD CONSTRAINT \"fk-{0}-zone_id\" \
                             FOREIGN KEY (\"zone_id\") REFERENCES \"zone\" (\"id\") ON DELETE CASCADE",
                            s.name
                        ))
                        .await?;
                    }
                }
            }

            for s in &work {
                if !cascades(m, &s.name).await? {
                    return Err(DbErr::Custom(format!(
                        "{}: rebuilt but its zone_id still does not cascade",
                        s.name
                    )));
                }
            }
            tracing::info!(tables = work.len(), "m0009: record tables now cascade from their zone");
            Ok(())
        }

        /// Empty for the same reason as `m0008`: putting the constraint back would restore a state
        /// in which deleting a zone fails, and nothing here is data that could be restored anyway.
        async fn down(&self, _m: &SchemaManager) -> Result<(), DbErr> {
            Ok(())
        }
    }
}

/// relativelylight **0.5**: its new `auth` columns and tables, and our API keys moving into its
/// `auth_api_key` (`docs/MIGRATION-0.5.md` §2 + §3 in the library).
///
/// - **`api_key` → `auth_api_key`.** The library now owns API keys, in a table of the same shape plus
///   `created_at`. A rename keeps every row, id and hash — the stored hash is the SHA-256 hex of the
///   raw key in both, so every key already handed to a device keeps working — and keeps the
///   `ON DELETE CASCADE` `m0008` gave the owner key. `created_at` is `0` for the moved rows: the old
///   table never recorded it, and a recognisably unknown date beats an invented one.
/// - **Six columns** on `auth_user` / `auth_session`, which every account read selects, so they are
///   needed before the first login; and **two tables** for passkeys (unused here: the `passkeys`
///   feature is off, but the library's account reads join nothing on them and its prune sweeps them).
///
/// **Guarded throughout**, for `m0007`'s reason: `m0001_init` builds the auth tables from the *live*
/// `auth::table_create_statements`, so a database created on 0.5 already has every column and table,
/// and no `api_key`, by the time this runs. Each piece checks before it acts.
///
/// **One-way**, like `m0008`: the previous binary would find its `api_key` gone. `down` is empty.
mod m0010_relativelylight_0_5 {
    use super::frozen::auth::{api_key, passkey, webauthn_challenge};
    use sea_orm::{ConnectionTrait, Schema, Statement};
    use sea_orm_migration::prelude::*;

    pub struct Migration;

    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m0010_relativelylight_0_5"
        }
    }

    /// The six columns 0.5 added, as relativelylight 0.5/0.6's `auth::upgrade::table_alter_statements`
    /// defined them. Written out here because 0.7 removes `auth::upgrade` (its `docs/TODO.md`): this step
    /// is applied history and must keep existing — the migrator refuses to start with an applied step
    /// missing — so what it does has to live in the app. Frozen: a later library change to these columns
    /// is a new step, never an edit here.
    fn new_columns() -> [(&'static str, ColumnDef); 6] {
        let col = |name: &str| ColumnDef::new(Alias::new(name));
        [
            // The WebAuthn user handle; unique, through the index below.
            ("auth_user", col("passkey_handle").string().null().to_owned()),
            // "Password change required".
            ("auth_user", col("password_changed_at").big_integer().null().to_owned()),
            ("auth_user", col("must_change_password").boolean().not_null().default(false).to_owned()),
            // How a session was authenticated; an SSO account's confirmation at its provider.
            ("auth_session", col("method").string().not_null().default("").to_owned()),
            ("auth_session", col("passkey_class").string().null().to_owned()),
            ("auth_session", col("reauth_until").big_integer().null().to_owned()),
        ]
    }

    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        async fn up(&self, m: &SchemaManager) -> Result<(), DbErr> {
            move_api_keys(m).await?;

            // 0.5's three new tables. `IF NOT EXISTS`, so the `auth_api_key` just renamed into place
            // stays as it is. Built from the frozen copies `m0001` builds from (relativelylight
            // 0.6.0's); until the freeze, from the library's live entities — the same tables then.
            let schema = Schema::new(m.get_database_backend());
            for mut stmt in [
                schema.create_table_from_entity(api_key::Entity),
                schema.create_table_from_entity(passkey::Entity),
                schema.create_table_from_entity(webauthn_challenge::Entity),
            ] {
                m.create_table(stmt.if_not_exists().to_owned()).await?;
            }

            // One `ALTER TABLE` per column: SQLite takes one at a time.
            let mut added_handle = false;
            for (table, mut column) in new_columns() {
                let name = column.get_column_name();
                if !m.has_column(table, &name).await? {
                    m.alter_table(Table::alter().table(Alias::new(table)).add_column(&mut column).to_owned())
                        .await?;
                    added_handle |= name == "passkey_handle";
                }
            }
            // The handle's uniqueness. A fresh table has it inline; only a column added above needs
            // the index (SQLite cannot add a `UNIQUE` column).
            if added_handle {
                m.create_index(
                    Index::create()
                        .name("idx-auth_user-passkey_handle")
                        .table(Alias::new("auth_user"))
                        .col(Alias::new("passkey_handle"))
                        .unique()
                        .to_owned(),
                )
                .await?;
            }
            Ok(())
        }

        async fn down(&self, _m: &SchemaManager) -> Result<(), DbErr> {
            Ok(())
        }
    }

    /// Rename our `api_key` to the library's `auth_api_key` and give it `created_at`. Nothing to do on a
    /// database that never had `api_key` (created on 0.5).
    async fn move_api_keys(m: &SchemaManager<'_>) -> Result<(), DbErr> {
        if !m.has_table("api_key").await? {
            return Ok(());
        }
        if m.has_table("auth_api_key").await? {
            // Only an empty one, which nothing could have written into but a partial earlier run of
            // the library's own `migrate`. Anything in it is real and an operator's call.
            let db = m.get_connection();
            let row = db
                .query_one_raw(Statement::from_string(
                    m.get_database_backend(),
                    r#"SELECT count(*) AS n FROM "auth_api_key""#.to_string(),
                ))
                .await?;
            let n: i64 = match row {
                Some(r) => r.try_get("", "n")?,
                None => 0,
            };
            if n > 0 {
                return Err(DbErr::Custom(format!(
                    "m0010: both api_key and auth_api_key exist and auth_api_key has {n} rows; \
                     merge them by hand, then drop api_key"
                )));
            }
            m.drop_table(Table::drop().table(Alias::new("auth_api_key")).to_owned()).await?;
        }
        m.rename_table(Table::rename().table(Alias::new("api_key"), Alias::new("auth_api_key")).to_owned())
            .await?;
        if !m.has_column("auth_api_key", "created_at").await? {
            m.alter_table(
                Table::alter()
                    .table(Alias::new("auth_api_key"))
                    .add_column(ColumnDef::new(Alias::new("created_at")).big_integer().not_null().default(0))
                    .to_owned(),
            )
            .await?;
        }
        tracing::info!("m0010: api_key is now relativelylight's auth_api_key; every key keeps working");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{ConnectionTrait, Database, DatabaseConnection, Schema, Statement};
    use std::collections::BTreeMap;

    async fn rows(db: &DatabaseConnection, sql: &str) -> Vec<sea_orm::QueryResult> {
        db.query_all_raw(Statement::from_string(db.get_database_backend(), sql)).await.unwrap()
    }

    fn text(r: &sea_orm::QueryResult, col: &str) -> String {
        r.try_get::<String>("", col).unwrap()
    }

    /// The `CREATE` statements `m0001` alone leaves in a fresh SQLite database, one per line, sorted
    /// by object name.
    async fn m0001_sqlite_ddl() -> Vec<String> {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&db, Some(1)).await.unwrap();
        rows(
            &db,
            "SELECT sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' \
             AND name <> 'seaql_migrations' AND sql IS NOT NULL ORDER BY name",
        )
        .await
        .iter()
        .map(|r| format!("{};", text(r, "sql")))
        .collect()
    }

    /// **`m0001` builds the same tables forever** — the time capsule in `frozen` works only
    /// if nothing reaches into it. This pins its output, statement for statement, against
    /// `m0001.sqlite.sql`, which was generated from the step before the freeze (0.4.10).
    ///
    /// If this fails after a change to `frozen`: undo the change — a schema change is a new
    /// migration step. If it fails after a **SeaORM upgrade** with nothing else changed, SeaORM now
    /// renders the same entities differently (1.1 → 2.0 turned `bigint` into `integer` on SQLite, for
    /// one): check the new form means the same thing, then regenerate the file from the new output.
    #[tokio::test]
    async fn m0001_is_frozen() {
        let pinned: Vec<&str> = include_str!("m0001.sqlite.sql")
            .lines()
            .filter(|l| !l.starts_with("--") && !l.trim().is_empty())
            .collect();
        let built = m0001_sqlite_ddl().await;
        assert_eq!(built, pinned, "m0001_init no longer builds what it built when frozen");
    }

    /// One table, as far as the drift check compares it: each column's affinity, nullability and
    /// primary-key position, and each foreign key with its `ON DELETE`.
    type Shape = (BTreeMap<String, String>, Vec<String>);

    /// SQLite's column-affinity rule (§3.1 of its datatype docs), so `bigint` from an `ALTER` and
    /// `integer` from `create_table_from_entity` compare equal — they are the same column.
    fn affinity(decl: &str) -> &'static str {
        let t = decl.to_ascii_uppercase();
        if t.contains("INT") {
            "INTEGER"
        } else if ["CHAR", "CLOB", "TEXT"].iter().any(|k| t.contains(k)) {
            "TEXT"
        } else if t.is_empty() || t.contains("BLOB") {
            "BLOB"
        } else if ["REAL", "FLOA", "DOUB"].iter().any(|k| t.contains(k)) {
            "REAL"
        } else {
            "NUMERIC"
        }
    }

    async fn shapes(db: &DatabaseConnection) -> BTreeMap<String, Shape> {
        let mut out = BTreeMap::new();
        let tables = rows(
            db,
            "SELECT name FROM sqlite_master WHERE type = 'table' \
             AND name NOT LIKE 'sqlite_%' AND name <> 'seaql_migrations'",
        )
        .await;
        for t in tables.iter().map(|r| text(r, "name")) {
            let cols = rows(
                db,
                &format!(
                    "SELECT name, type, \"notnull\" AS nn, pk FROM pragma_table_info('{t}')"
                ),
            )
            .await
            .iter()
            .map(|r| {
                let nn: i32 = r.try_get("", "nn").unwrap();
                let pk: i32 = r.try_get("", "pk").unwrap();
                (text(r, "name"), format!("{} nn={nn} pk={pk}", affinity(&text(r, "type"))))
            })
            .collect();
            let mut fks: Vec<String> = rows(
                db,
                &format!(
                    "SELECT \"from\" AS f, \"table\" AS t, \"to\" AS c, on_delete AS d \
                     FROM pragma_foreign_key_list('{t}')"
                ),
            )
            .await
            .iter()
            .map(|r| format!("{} -> {}.{} ON DELETE {}", text(r, "f"), text(r, "t"), text(r, "c"), text(r, "d")))
            .collect();
            fks.sort();
            out.insert(t, (cols, fks));
        }
        out
    }

    /// **The migrations and the live entities agree.** A fresh database built by the migrator must
    /// have the tables, columns and foreign keys that `create_table_from_entity` would build from
    /// today's `crate::model` and today's relativelylight entities. Now that `m0001` is frozen, this is
    /// what catches a model change (or a library upgrade) that arrived without the migration step to
    /// match — the migrator would otherwise happily build a schema the code no longer fits.
    ///
    /// Compared: per table, each column's SQLite affinity, `NOT NULL` and primary-key position, and
    /// each foreign key with its `ON DELETE`. Not compared: defaults (an `ALTER ADD COLUMN … NOT NULL`
    /// must carry one the entity needn't), column order (an added column lands last), and indexes (the
    /// migrator names its own).
    #[tokio::test]
    async fn migrations_match_live_entities() {
        let migrated = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&migrated, None).await.unwrap();

        let live = Database::connect("sqlite::memory:").await.unwrap();
        let backend = live.get_database_backend();
        let schema = Schema::new(backend);
        use crate::model::{audit, idempotency, rr, rr_role, sync_task, zone, zone_role};
        let mut stmts = relativelylight::auth::table_create_statements(backend);
        stmts.extend([
            schema.create_table_from_entity(zone::Entity),
            schema.create_table_from_entity(rr::a::Entity),
            schema.create_table_from_entity(rr::aaaa::Entity),
            schema.create_table_from_entity(rr::ns::Entity),
            schema.create_table_from_entity(rr::ptr::Entity),
            schema.create_table_from_entity(rr::cname::Entity),
            schema.create_table_from_entity(rr::txt::Entity),
            schema.create_table_from_entity(rr::mx::Entity),
            schema.create_table_from_entity(rr::srv::Entity),
            schema.create_table_from_entity(rr::caa::Entity),
            schema.create_table_from_entity(rr::sshfp::Entity),
            schema.create_table_from_entity(rr::tlsa::Entity),
            schema.create_table_from_entity(rr::dnskey::Entity),
            schema.create_table_from_entity(rr::ds::Entity),
            schema.create_table_from_entity(rr::naptr::Entity),
            schema.create_table_from_entity(zone_role::Entity),
            schema.create_table_from_entity(rr_role::Entity),
            schema.create_table_from_entity(sync_task::Entity),
            schema.create_table_from_entity(idempotency::Entity),
            schema.create_table_from_entity(audit::Entity),
        ]);
        for stmt in &stmts {
            live.execute(stmt).await.unwrap();
        }

        let (want, got) = (shapes(&live).await, shapes(&migrated).await);
        let names = |m: &BTreeMap<String, Shape>| m.keys().cloned().collect::<Vec<_>>();
        assert_eq!(names(&got), names(&want), "migrated tables differ from the live entities");
        for (table, shape) in &want {
            assert_eq!(
                &got[table], shape,
                "table `{table}`: the migrated schema differs from the live entity — a model change \
                 needs a migration step"
            );
        }
    }
}
