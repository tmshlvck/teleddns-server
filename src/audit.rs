//! The audit sink: persists a row per state-changing request into the `audit` table (PRD §5.4). It is
//! the app-side [`WriteObserver`] relativelylight fires for the admin auto-CRUD and the auth handlers,
//! and it also exposes [`Audit::record`] for teleddns's own surfaces (DDNS, native API, CF facade,
//! the API-key card) and [`Audit::record_local`] for the ones with no request behind them at all (the
//! `admin` CLI subcommands, the first-start seed).
//!
//! **Every path that writes or deletes app state lands here.** There are exactly three ways in — the
//! observer (library-driven), `record` (a handler, principal already resolved), `record_local` (an
//! operator at a shell) — and the [`SOURCES`] list names every surface that uses one of them. A
//! library-emitted event names *itself* (`crud` / `auth-*`); teleddns names its own surfaces at the
//! call site. Nothing is rewritten in between — see the observer impl below. What is
//! deliberately *not* audited is machinery rather than action: the push journal (`sync_task`), the
//! `Idempotency-Key` store, a key's `last_used_at` stamp, sessions and the lockout counters. Each of
//! those is either a side effect of a write that is already audited, or a counter the admin console
//! shows live; a row per hit would bury the log without adding a fact. Add a *user-visible* write path
//! and it audits, no exceptions — see the invariant in AGENTS.md.
//!
//! It deliberately holds only `db` + the session-cookie name — **not** `AppState` or `Auth` — so
//! there's no reference cycle (AppState/Auth own the sink `Arc`). For observer events it resolves the
//! acting session user straight from the DB; direct callers pass the resolved principal.
//!
//! The client address is never derived here: an observer event carries the one
//! `middleware::resolve_real_ip` resolved at the edge, and our own handlers pass the `RealIp` they were
//! given — so an audit row names exactly the client the lockout counted and the access log printed.

use crate::model::{audit, now};
use crate::principal::Principal;
use axum_extra::extract::cookie::CookieJar;
use relativelylight::authz::Operation;
use relativelylight::observe::{WriteEvent, WriteObserver};
use sea_orm::ActiveValue::Set;
use sea_orm::{ActiveModelTrait, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter};
use serde_json::Value;
use std::net::IpAddr;

/// Every `source` value that can appear in the log, for the admin column's docs and as the one place
/// to look when adding a surface. The `autocrud` / `auth-*` rows come from relativelylight, which names
/// its own emitters (`observe::WriteEvent::source`); the rest are teleddns's, named at the `record` /
/// `record_local` call site.
///
/// `crud` is the older spelling of `autocrud` — relativelylight renamed it in 0.3 (a bare "crud" says
/// little in an app with CRUD screens of its own). Both stay listed because the rename isn't retroactive: a stored row keeps whichever spelling was
/// current when it was written, until it ages out of `audit_retention_days`. `keys` is the same kind
/// of fossil: our own API-key card wrote it until relativelylight 0.5 took the keys over, and a
/// mint or revoke is now `auth-profile` (on `auth_api_key/{id}`). `auth-login` is 0.5's too: every
/// completed console sign-in.
pub const SOURCES: &[&str] = &[
    "ddns", "api", "cfapi", "keys", "autocrud", "crud", "auth-login", "auth-profile", "auth-admin", "cli",
    "startup",
];

pub struct Audit {
    db: DatabaseConnection,
    cookie_name: String,
}

/// Who an audit row names: the account (if there is one), how it authenticated, and from where.
struct Actor {
    id: Option<i32>,
    name: String,
    auth_type: String,
    ip: String,
}

impl Actor {
    fn of(principal: &Principal, auth_type: &str, ip: IpAddr) -> Actor {
        Actor {
            id: Some(principal.user_id),
            name: principal.username.clone(),
            auth_type: auth_type.into(),
            ip: ip.to_string(),
        }
    }
}

impl Audit {
    pub fn new(db: DatabaseConnection, cookie_name: impl Into<String>) -> Self {
        Audit { db, cookie_name: cookie_name.into() }
    }

    /// Insert one audit row (best-effort — a failed audit write must never break the request).
    async fn insert(
        &self,
        source: &str,
        operation: &str,
        target: String,
        actor: &Actor,
        before: Option<Value>,
        after: Option<Value>,
    ) {
        let row = audit::ActiveModel {
            id: sea_orm::ActiveValue::NotSet,
            ts: Set(now()),
            source: Set(source.to_string()),
            operation: Set(operation.to_string()),
            target: Set(target),
            actor_user_id: Set(actor.id),
            actor_username: Set(actor.name.clone()),
            auth_type: Set(actor.auth_type.clone()),
            client_ip: Set(actor.ip.clone()),
            before: Set(before.map(|v| v.to_string())),
            after: Set(after.map(|v| v.to_string())),
        };
        if let Err(e) = row.insert(&self.db).await {
            tracing::warn!(error = %e, "failed to write audit row");
        }
    }

    /// One `delete` row per removed row, each carrying the row as its before-state and named
    /// `entity/id` — a log that cannot say what was deleted cannot be used to put it back.
    async fn deleted(&self, source: &str, entity: &str, actor: &Actor, rows: &[Value]) {
        for row in rows {
            self.insert(source, "delete", target_of(entity, row.get("id")), actor, Some(row.clone()), None)
                .await;
        }
    }

    /// Record an event from one of teleddns's own handlers (DDNS / native API / CF facade), where the
    /// principal + client IP are already resolved.
    #[allow(clippy::too_many_arguments)]
    pub async fn record(
        &self,
        source: &str,
        operation: &str,
        target: String,
        principal: &Principal,
        auth_type: &str,
        ip: IpAddr,
        before: Option<Value>,
        after: Option<Value>,
    ) {
        self.insert(source, operation, target, &Actor::of(principal, auth_type, ip), before, after).await;
    }

    /// Write one audit row per record that a zone deletion cascaded away, attributed to the session
    /// that asked for it. Takes the rows [`snapshot_zone_records`] captured beforehand, since they no
    /// longer exist to be read.
    pub async fn record_cascaded(
        &self,
        source: &str,
        headers: &axum::http::HeaderMap,
        ip: IpAddr,
        records: &[Value],
    ) {
        if records.is_empty() {
            return;
        }
        let actor = self.session_actor(headers, ip).await;
        self.deleted(source, "rr", &actor, records).await;
    }

    /// The same, for a surface that has already resolved its principal (the native API).
    pub async fn record_cascaded_as(
        &self,
        source: &str,
        principal: &Principal,
        auth_type: &str,
        ip: IpAddr,
        records: &[Value],
    ) {
        self.deleted(source, "rr", &Actor::of(principal, auth_type, ip), records).await;
    }

    /// Record an event with **no request behind it**: an `admin` CLI subcommand, or the first-start
    /// seed. There is no session to resolve and no client to name, so the actor is the operator at the
    /// shell — read from the environment — and the address is the literal `local`.
    ///
    /// `actor_user_id` stays `NULL` on purpose: a shell account is not an app account, and mapping the
    /// two by name would put an identity in the log that nothing ever authenticated. What the row does
    /// prove is that the change came from the host, not the network — which is the distinction that
    /// matters when a zone changes and no API call explains it.
    pub async fn record_local(
        &self,
        source: &str,
        operation: &str,
        target: String,
        before: Option<Value>,
        after: Option<Value>,
    ) {
        let actor = Actor { id: None, name: local_actor(), auth_type: "local".into(), ip: "local".into() };
        self.insert(source, operation, target, &actor, before, after).await;
    }

    /// Resolve the acting session user from the request cookie (the admin auto-CRUD and auth handlers
    /// are session-authenticated).
    async fn session_actor(&self, headers: &axum::http::HeaderMap, ip: IpAddr) -> Actor {
        let jar = CookieJar::from_headers(headers);
        if let Some(cookie) = jar.get(&self.cookie_name) {
            if let Ok(Some(s)) = relativelylight::auth::session::Entity::find_by_id(cookie.value().to_string())
                .one(&self.db)
                .await
            {
                if let Ok(Some(u)) =
                    relativelylight::auth::user::Entity::find_by_id(s.user_id).one(&self.db).await
                {
                    return Actor { id: Some(u.id), name: u.username, auth_type: "session".into(), ip: ip.to_string() };
                }
            }
        }
        Actor { id: None, name: "-".into(), auth_type: "none".into(), ip: ip.to_string() }
    }

    /// The same for an actor the emitter already authenticated and names (`WriteEvent::actor`). The id
    /// is looked up so the row links to the account like a session-resolved one does.
    async fn named_actor(&self, username: &str, ip: IpAddr) -> Actor {
        let id = relativelylight::auth::user::Entity::find()
            .filter(relativelylight::auth::user::Column::Username.eq(username))
            .one(&self.db)
            .await
            .ok()
            .flatten()
            .map(|u| u.id);
        Actor { id, name: username.to_string(), auth_type: "session".into(), ip: ip.to_string() }
    }
}

/// Name the operator running a CLI subcommand. `SUDO_USER` first — under `sudo` the interesting name
/// is the human, not `root`. `-` when the process has no environment to speak of (a systemd unit).
fn local_actor() -> String {
    for var in ["SUDO_USER", "USER", "LOGNAME"] {
        match std::env::var(var) {
            Ok(v) if !v.is_empty() => return v,
            _ => {}
        }
    }
    "-".into()
}

fn op_str(op: Operation) -> &'static str {
    match op {
        Operation::Create => "create",
        Operation::Update => "update",
        Operation::Delete => "delete",
        Operation::List => "list",
        Operation::Read => "read",
    }
}

#[async_trait::async_trait]
impl WriteObserver for Audit {
    async fn on_write(&self, ev: &WriteEvent<'_>) {
        // The address is already resolved at the edge — see the module docs.
        let actor = match ev.actor {
            // Every `auth` event names its caller (relativelylight 0.4). Prefer that to the cookie: a
            // self-service password change rotates the session before the event fires, so the cookie
            // resolves to nobody and the row used to say `-`.
            Some(name) => self.named_actor(name, ev.client_ip).await,
            None => self.session_actor(ev.headers, ev.client_ip).await,
        };
        // The event's `source` is stored verbatim: the library names its own emitters, and translating
        // its vocabulary here would only hide which version wrote a row.
        //
        // **A delete gets one row per record it removed** — `before_rows`, its only shape since 0.6, so
        // "delete all matching" says what went, not just that something went from `rr_a`.
        if !ev.before_rows.is_empty() {
            self.deleted(ev.source, ev.entity, &actor, ev.before_rows).await;
            return;
        }
        let target = match &ev.key {
            Some(k) => format!("{}/{}", ev.entity, k),
            None => ev.entity.to_string(),
        };
        self.insert(ev.source, op_str(ev.op), target, &actor, ev.before.clone(), ev.after.clone()).await;
    }
}

/// Every record of these zones, as the API renders them, captured **before** a delete that will
/// take them.
///
/// A record removed by the database's `ON DELETE CASCADE` (migration `m0009`) is invisible to the
/// write observer: no application code deletes it, and by the time anything is notified the row is
/// gone. So a zone deletion that should say *what it destroyed* has to look first — there is no
/// after-the-fact way to recover it. Both surfaces do (`web::admin_save`, `api::zones::delete`);
/// the cascade remains what actually removes them.
pub async fn snapshot_zone_records(db: &DatabaseConnection, zone_ids: &[i32]) -> Vec<Value> {
    let mut out = Vec::new();
    for id in zone_ids {
        if let Ok(views) = crate::api::record_view::collect_views(db, *id, None, None).await {
            out.extend(views);
        }
    }
    out
}

/// `entity/pk` for an audited row, or the bare entity when the row carries no usable key. Rendered
/// without JSON quoting, so a string key reads as `zone/example.com.`, not `zone/"example.com."`.
fn target_of(entity: &str, id: Option<&serde_json::Value>) -> String {
    match id {
        Some(serde_json::Value::String(s)) => format!("{entity}/{s}"),
        Some(v) if !v.is_null() => format!("{entity}/{v}"),
        _ => entity.to_string(),
    }
}

/// Delete audit rows older than `retention_days` (best-effort). Called at startup.
///
/// Retention is the one thing that removes rows from the log, so it records *itself* — otherwise the
/// only trace of a gap in the history would be the gap. The row survives the pass that wrote it (it is
/// newer than the cutoff), and is in turn pruned by a later one.
pub async fn prune(db: &DatabaseConnection, retention_days: u32, sink: &Audit) {
    if retention_days == 0 {
        return; // 0 = keep forever
    }
    let cutoff = now() - (retention_days as i64) * 86400;
    match audit::Entity::delete_many().filter(audit::Column::Ts.lt(cutoff)).exec(db).await {
        Ok(r) if r.rows_affected > 0 => {
            tracing::info!(pruned = r.rows_affected, "pruned old audit rows");
            sink.record_local(
                "startup",
                "delete",
                "audit".into(),
                Some(serde_json::json!({ "pruned": r.rows_affected, "older_than": cutoff })),
                None,
            )
            .await;
        }
        Err(e) => tracing::warn!(error = %e, "audit prune failed"),
        _ => {}
    }
}
