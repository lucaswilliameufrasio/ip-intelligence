use crate::{
    App,
    handlers::{health, lookup, metrics, openasn},
};
use axum::{
    Router,
    extract::Request,
    http::{HeaderValue, header},
    middleware::{self, Next},
    response::Response,
    routing::get,
};
async fn no_store_v1(request: Request, next: Next) -> Response {
    let is_v1 = request.uri().path() == "/metrics" || request.uri().path().starts_with("/v1/");
    let mut response = next.run(request).await;
    if is_v1 {
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

pub(crate) fn router(app: App) -> Router {
    Router::new()
        .route("/healthz", get(health))
        .route("/metrics", get(metrics))
        .route("/v1/ips/{ip}", get(lookup))
        .route("/v1/ips/{ip}/openasn", get(openasn))
        .layer(middleware::from_fn(no_store_v1))
        .with_state(app)
}
