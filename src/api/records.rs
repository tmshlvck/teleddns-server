//! Native API record endpoints over the unified view. Listing needs Zone Manager; reading/updating an
//! A/AAAA needs RR Manager on that label; every other read/update and any create/delete needs Zone
//! Manager. Pagination + `?type`/
//! `?name` filters + `X-Total-Count`; POST honors Idempotency-Key.

use super::record_view;
use super::zones::{load_zone, record_allowed, zone_allowed};
use super::{err, map_api_error, require_bearer, Page};
use crate::app::AppState;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use relativelylight::middleware::RealIp;
use serde_json::{json, Value};
use std::collections::HashMap;

/// GET /api/zones/{id}/rr — list (Zone Manager), paginated, `?type`/`?name` filters, `X-Total-Count`.
pub async fn list(
    State(app): State<AppState>,
    headers: HeaderMap,
    RealIp(ip): RealIp,
    Path(id): Path<i32>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let who = match require_bearer(&app, &headers, ip).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if load_zone(&app, id).await.is_none() {
        return err(StatusCode::NOT_FOUND, "zone not found");
    }
    if !zone_allowed(&app, &who, id).await {
        return err(StatusCode::FORBIDDEN, "insufficient access");
    }
    let page = Page::from_query(&q);
    let all = match record_view::collect_views(&app.db, id, q.get("type").map(String::as_str), q.get("name").map(String::as_str)).await {
        Ok(v) => v,
        Err(e) => return map_api_error(e),
    };
    let total = all.len();
    let window: Vec<Value> = all.into_iter().skip(page.offset()).take(page.per_page as usize).collect();
    (
        [("X-Total-Count", total.to_string())],
        Json(json!({ "data": window, "page": page.page, "per_page": page.per_page, "total": total })),
    )
        .into_response()
}

/// GET /api/zones/{id}/rr/{rrid} — A/AAAA need RR Manager on the label; else Zone Manager.
pub async fn get_one(
    State(app): State<AppState>,
    headers: HeaderMap,
    RealIp(ip): RealIp,
    Path((id, rrid)): Path<(i32, String)>,
) -> Response {
    let who = match require_bearer(&app, &headers, ip).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if load_zone(&app, id).await.is_none() {
        return err(StatusCode::NOT_FOUND, "zone not found");
    }
    let view = match record_view::get_record(&app.db, id, &rrid).await {
        Ok(v) => v,
        Err(e) => return map_api_error(e),
    };
    if !record_allowed(&app, &who, id, &view).await {
        return err(StatusCode::FORBIDDEN, "insufficient access");
    }
    Json(view).into_response()
}

/// POST /api/zones/{id}/rr — create (Zone Manager). Honors Idempotency-Key.
pub async fn create(
    State(app): State<AppState>,
    headers: HeaderMap,
    RealIp(ip): RealIp,
    Path(id): Path<i32>,
    Json(body): Json<Value>,
) -> Response {
    let who = match require_bearer(&app, &headers, ip).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if load_zone(&app, id).await.is_none() {
        return err(StatusCode::NOT_FOUND, "zone not found");
    }
    // Creating any type needs the whole zone.
    if !zone_allowed(&app, &who, id).await {
        return err(StatusCode::FORBIDDEN, "creating a record requires Zone Manager on the zone");
    }
    if let Err(r) = super::idempotency::begin(&app, &who, &headers, &body).await {
        return r;
    }
    let view = match record_view::create_record(&app.db, id, app.cfg.default_ttl as i32, &body).await {
        Ok(v) => v,
        Err(e) => return map_api_error(e),
    };
    tracing::info!(actor = %who.username, source = "api", zone_id = id, "record created");
    let target = format!("rr/{}", view.get("id").and_then(|v| v.as_str()).unwrap_or(""));
    app.audit
        .record("api", "create", target, &who, "bearer",
                ip, None, Some(view.clone()))
        .await;
    let stored = super::idempotency::Stored { status: 201, body: view.clone() };
    super::idempotency::finish(&app, &who, &headers, &body, &stored).await;
    (StatusCode::CREATED, Json(view)).into_response()
}

/// PUT /api/zones/{id}/rr/{rrid} — A/AAAA need RR Manager on the label; else Zone Manager.
pub async fn update(
    State(app): State<AppState>,
    headers: HeaderMap,
    RealIp(ip): RealIp,
    Path((id, rrid)): Path<(i32, String)>,
    Json(body): Json<Value>,
) -> Response {
    let who = match require_bearer(&app, &headers, ip).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if load_zone(&app, id).await.is_none() {
        return err(StatusCode::NOT_FOUND, "zone not found");
    }
    // The record's current label decides the RR Manager check.
    let existing = match record_view::get_record(&app.db, id, &rrid).await {
        Ok(v) => v,
        Err(e) => return map_api_error(e),
    };
    if !record_allowed(&app, &who, id, &existing).await {
        return err(StatusCode::FORBIDDEN, "insufficient access");
    }
    let view = match record_view::update_record(&app.db, id, &rrid, app.cfg.default_ttl as i32, &body).await {
        Ok(v) => v,
        Err(e) => return map_api_error(e),
    };
    app.audit
        .record("api", "update", format!("rr/{rrid}"), &who, "bearer",
                ip, Some(existing), Some(view.clone()))
        .await;
    Json(view).into_response()
}

/// DELETE /api/zones/{id}/rr/{rrid} — needs Zone Manager (an RR Manager never deletes).
pub async fn delete(
    State(app): State<AppState>,
    headers: HeaderMap,
    RealIp(ip): RealIp,
    Path((id, rrid)): Path<(i32, String)>,
) -> Response {
    let who = match require_bearer(&app, &headers, ip).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if load_zone(&app, id).await.is_none() {
        return err(StatusCode::NOT_FOUND, "zone not found");
    }
    if !zone_allowed(&app, &who, id).await {
        return err(StatusCode::FORBIDDEN, "deleting a record requires Zone Manager on the zone");
    }
    match record_view::delete_record(&app.db, id, &rrid).await {
        Ok(v) => {
            app.audit
                .record("api", "delete", format!("rr/{rrid}"), &who, "bearer",
                        ip, Some(v.clone()), None)
                .await;
            Json(v).into_response()
        }
        Err(e) => map_api_error(e),
    }
}

