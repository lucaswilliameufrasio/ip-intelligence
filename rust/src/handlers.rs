use crate::{App, ip::parse_public, provider::Failure};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
type ApiError = (StatusCode, Json<Value>);

fn err(status: StatusCode, message: &str) -> ApiError {
    (status, Json(json!({"error": message})))
}
pub(crate) async fn lookup(
    State(a): State<App>,
    headers: HeaderMap,
    Path(ip): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let supplied = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if !bool::from(supplied.as_bytes().ct_eq(a.key.as_bytes())) {
        return Err(err(StatusCode::UNAUTHORIZED, "unauthorized"));
    }
    let ip = parse_public(&ip)
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "public IPv4/IPv6 required"))?;
    a.lookup(ip).await.map(Json).map_err(|e| match e {
        Failure::Busy => err(StatusCode::SERVICE_UNAVAILABLE, "lookup capacity exhausted"),
        Failure::RateLimited => err(StatusCode::SERVICE_UNAVAILABLE, "provider rate limited"),
        Failure::Unavailable => err(StatusCode::BAD_GATEWAY, "provider data unavailable"),
        Failure::Upstream => err(StatusCode::BAD_GATEWAY, "provider lookup failed"),
    })
}

pub(crate) async fn health() -> &'static str {
    "ok"
}
