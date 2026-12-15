use crate::{App, ip::parse_public, provider::Failure};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use serde_json::{Value, json};
use std::{sync::atomic::Ordering::Relaxed, time::Instant};
type ApiError = (StatusCode, Json<Value>);

fn err(status: StatusCode, message: &str) -> ApiError {
    (status, Json(json!({"error": message})))
}
fn authenticate(a: &App, headers: &HeaderMap) -> Result<usize, ApiError> {
    let supplied = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    a.consumers
        .identify(supplied)
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "unauthorized"))
}

pub(crate) async fn metrics(
    State(a): State<App>,
    headers: HeaderMap,
) -> Result<([(&'static str, &'static str); 1], String), ApiError> {
    if authenticate(&a, &headers)? != 0 {
        return Err(err(StatusCode::UNAUTHORIZED, "unauthorized"));
    }
    Ok((
        [("content-type", "text/plain; version=0.0.4; charset=utf-8")],
        a.metrics.render(),
    ))
}

pub(crate) async fn lookup(
    State(a): State<App>,
    headers: HeaderMap,
    Path(ip): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let id = authenticate(&a, &headers)?;
    let started = Instant::now();
    if !a.consumers.admit(id, started) {
        a.metrics.rejected.fetch_add(1, Relaxed);
        return Err(err(
            StatusCode::TOO_MANY_REQUESTS,
            "consumer rate limit exceeded",
        ));
    }
    let ip = parse_public(&ip)
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "public IPv4/IPv6 required"))?;
    let result = a.lookup(ip).await;
    a.metrics
        .latency_us
        .fetch_add(started.elapsed().as_micros() as u64, Relaxed);
    a.metrics.completed.fetch_add(1, Relaxed);
    if result.is_err() {
        a.metrics.errors.fetch_add(1, Relaxed);
    }
    result.map(Json).map_err(|e| match e {
        Failure::CircuitOpen => err(
            StatusCode::SERVICE_UNAVAILABLE,
            "provider temporarily unavailable",
        ),
        Failure::Busy => err(StatusCode::SERVICE_UNAVAILABLE, "lookup capacity exhausted"),
        Failure::RateLimited => err(StatusCode::SERVICE_UNAVAILABLE, "provider rate limited"),
        Failure::Unavailable => err(StatusCode::BAD_GATEWAY, "provider data unavailable"),
        Failure::Upstream => err(StatusCode::BAD_GATEWAY, "provider lookup failed"),
    })
}

pub(crate) async fn health() -> &'static str {
    "ok"
}
