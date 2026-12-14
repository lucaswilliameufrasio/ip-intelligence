use axum::{
    Json, Router,
    extract::{Path, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::Response,
    routing::get,
};
use moka::future::Cache;
use serde_json::{Value, json};
use std::{env, net::IpAddr, sync::Arc, time::Duration};
use subtle::ConstantTimeEq;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::sync::Semaphore;

const IPINFO_BASE_URL: &str = "https://api.ipinfo.io";
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Clone)]
struct App {
    http: reqwest::Client,
    token: Arc<str>,
    key: Arc<str>,
    plan: Arc<str>,
    upstream_base: Arc<str>,
    cache: Cache<IpAddr, Value>,
    permits: Arc<Semaphore>,
}
type ApiError = (StatusCode, Json<Value>);

fn err(status: StatusCode, message: &str) -> ApiError {
    (status, Json(json!({"error": message})))
}

fn parse_public(s: &str) -> Option<IpAddr> {
    let ip: IpAddr = s.parse().ok()?;
    let ip = match ip {
        IpAddr::V6(v) => v.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        _ => ip,
    };
    let public = match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            !v.is_private()
                && !v.is_loopback()
                && !v.is_link_local()
                && !v.is_multicast()
                && !v.is_unspecified()
                && !v.is_broadcast()
                && !v.is_documentation()
                && a != 0
                && a < 224
                && !(a == 100 && (64..=127).contains(&b))
                && !(a == 198 && (b == 18 || b == 19))
                && !(a == 192 && b == 0 && c == 0)
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            // Limit to global-unicast space and reject documentation/benchmark ranges.
            (s[0] & 0xe000) == 0x2000
                && !(s[0] == 0x2001 && s[1] == 0xdb8)
                && !(s[0] == 0x2001 && s[1] == 2 && s[2] == 0)
                && !(s[0] == 0x3fff && s[1] & 0xf000 == 0)
        }
    };
    public.then_some(ip)
}

fn string(v: &Value, path: &str) -> String {
    v.pointer(path)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned()
}

fn first(v: &Value, a: &str, b: &str) -> String {
    let s = string(v, a);
    if s.is_empty() { string(v, b) } else { s }
}

fn boolean(v: &Value, path: &str) -> Value {
    v.pointer(path)
        .and_then(Value::as_bool)
        .map(Value::Bool)
        .unwrap_or(Value::Null)
}

fn normalize(v: &Value, ip: IpAddr, plan: &str) -> Value {
    json!({
        "ip": ip.to_string(),
        "plan": plan,
        "observed_at": OffsetDateTime::now_utc().format(&Rfc3339).expect("UTC clock outside RFC 3339 range"),
        "asn": first(v, "/as/asn", "/asn"),
        "as_name": first(v, "/as/name", "/as_name"),
        "as_domain": first(v, "/as/domain", "/as_domain"),
        "as_type": string(v, "/as/type"),
        "country_code": first(v, "/geo/country_code", "/country_code"),
        "region": string(v, "/geo/region"),
        "city": string(v, "/geo/city"),
        "carrier": string(v, "/mobile/name"),
        "is_anonymous": boolean(v, "/is_anonymous"),
        "is_hosting": boolean(v, "/is_hosting"),
        "is_mobile": boolean(v, "/is_mobile"),
        "is_anycast": boolean(v, "/is_anycast"),
        "is_vpn": boolean(v, "/anonymous/is_vpn"),
        "is_proxy": boolean(v, "/anonymous/is_proxy"),
        "is_tor": boolean(v, "/anonymous/is_tor"),
        "is_relay": boolean(v, "/anonymous/is_relay"),
        "is_res_proxy": boolean(v, "/anonymous/is_res_proxy"),
        "privacy_service": string(v, "/anonymous/name"),
        "proxy_last_seen": string(v, "/anonymous/last_seen"),
        "proxy_percent_days_seen": v
            .pointer("/anonymous/percent_days_seen")
            .and_then(Value::as_i64),
    })
}

#[derive(Debug)]
enum Failure {
    Busy,
    Upstream,
    RateLimited,
    Unavailable,
}

fn is_truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(value)) => *value,
        Some(Value::String(value)) => !value.trim().is_empty(),
        Some(Value::Number(value)) => value.as_f64().is_some_and(|value| value != 0.0),
        Some(Value::Array(value)) => !value.is_empty(),
        Some(Value::Object(value)) => !value.is_empty(),
    }
}

fn is_rejected_payload(v: &Value, ip: IpAddr) -> bool {
    let returned_ip = v.get("ip").and_then(Value::as_str).and_then(parse_public);
    returned_ip != Some(ip)
        || ["error", "bogon", "is_bogon"]
            .into_iter()
            .any(|field| is_truthy(v.get(field)))
}

async fn read_limited_body(mut response: reqwest::Response) -> Result<Vec<u8>, Failure> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
    {
        return Err(Failure::Upstream);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| Failure::Upstream)? {
        if chunk.len() > MAX_RESPONSE_BYTES - body.len() {
            return Err(Failure::Upstream);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

async fn fetch(a: &App, ip: IpAddr) -> Result<Value, Failure> {
    let _permit = a
        .permits
        .clone()
        .try_acquire_owned()
        .map_err(|_| Failure::Busy)?;
    let endpoint = if a.plan.as_ref() == "lite" {
        "lite"
    } else {
        "lookup"
    };
    let response = a
        .http
        .get(format!(
            "{}/{endpoint}/{ip}",
            a.upstream_base.trim_end_matches('/')
        ))
        .basic_auth(a.token.as_ref(), Some(""))
        .send()
        .await
        .map_err(|_| Failure::Upstream)?;
    if response.status().as_u16() == 429 {
        return Err(Failure::RateLimited);
    }
    if !response.status().is_success() {
        return Err(Failure::Upstream);
    }
    let body = read_limited_body(response).await?;
    let v: Value = serde_json::from_slice(&body).map_err(|_| Failure::Upstream)?;
    if is_rejected_payload(&v, ip) {
        return Err(Failure::Unavailable);
    }
    Ok(normalize(&v, ip, &a.plan))
}

async fn lookup(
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
    // Moka coalesces concurrent cache misses for the same IP. Errors are never cached.
    a.cache
        .try_get_with(ip, fetch(&a, ip))
        .await
        .map(Json)
        .map_err(|e| match e.as_ref() {
            Failure::Busy => err(StatusCode::SERVICE_UNAVAILABLE, "lookup capacity exhausted"),
            Failure::RateLimited => err(StatusCode::SERVICE_UNAVAILABLE, "provider rate limited"),
            Failure::Unavailable => err(StatusCode::BAD_GATEWAY, "provider data unavailable"),
            Failure::Upstream => err(StatusCode::BAD_GATEWAY, "provider lookup failed"),
        })
}

async fn health() -> &'static str {
    "ok"
}

async fn no_store_v1(request: Request, next: Next) -> Response {
    let is_v1 = request.uri().path() == "/v1" || request.uri().path().starts_with("/v1/");
    let mut response = next.run(request).await;
    if is_v1 {
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

fn router(app: App) -> Router {
    Router::new()
        .route("/healthz", get(health))
        .route("/v1/ips/{ip}", get(lookup))
        .layer(middleware::from_fn(no_store_v1))
        .with_state(app)
}

fn required(name: &str) -> String {
    let s = env::var(name).unwrap_or_default();
    assert!(!s.trim().is_empty(), "{name} required");
    s
}

fn valid_service_key(key: &str) -> bool {
    key.len() >= 32 && key.bytes().all(|byte| byte.is_ascii_graphic())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = terminate.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let token = required("IPINFO_TOKEN");
    let key = required("SERVICE_API_KEY");
    assert!(
        key.len() >= 32,
        "SERVICE_API_KEY must have at least 32 characters"
    );
    assert!(
        valid_service_key(&key),
        "SERVICE_API_KEY must contain only visible ASCII characters"
    );
    let plan = env::var("IPINFO_PLAN").unwrap_or_else(|_| "lite".into());
    assert!(
        matches!(plan.as_str(), "lite" | "core" | "plus" | "max"),
        "invalid IPINFO_PLAN"
    );
    let ttl: u64 = env::var("CACHE_TTL_SECONDS")
        .unwrap_or_else(|_| "21600".into())
        .parse()?;
    assert!(ttl > 0);
    let capacity: u64 = env::var("CACHE_MAX_ENTRIES")
        .unwrap_or_else(|_| "50000".into())
        .parse()?;
    assert!(capacity > 0);
    let concurrency: usize = env::var("MAX_CONCURRENT_LOOKUPS")
        .unwrap_or_else(|_| "16".into())
        .parse()?;
    assert!(concurrency > 0 && concurrency <= 1024);
    let app = App {
        http: reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()?,
        token: token.into(),
        key: key.into(),
        plan: plan.into(),
        upstream_base: IPINFO_BASE_URL.into(),
        cache: Cache::builder()
            .max_capacity(capacity)
            .time_to_live(Duration::from_secs(ttl))
            .build(),
        permits: Arc::new(Semaphore::new(concurrency)),
    };
    let listener = tokio::net::TcpListener::bind(
        env::var("LISTEN_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".into()),
    )
    .await?;
    axum::serve(listener, router(app))
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, Bytes};
    use axum::response::IntoResponse;
    use std::collections::HashMap;
    use tokio::{net::TcpListener, sync::Mutex, task::JoinHandle};

    const TEST_KEY: &str = "test-key-0123456789abcdef0123456789";

    #[test]
    fn addresses() {
        assert!(parse_public("8.8.8.8").is_some());
        assert!(parse_public("100.64.0.1").is_none());
        assert!(parse_public("::ffff:127.0.0.1").is_none());
        assert!(parse_public("2001:db8::1").is_none());
    }

    #[test]
    fn absent_is_unknown() {
        let v = normalize(
            &json!({"ip":"8.8.8.8","asn":"AS15169"}),
            "8.8.8.8".parse().unwrap(),
            "lite",
        );
        assert!(v["is_res_proxy"].is_null());
        assert_eq!(v["asn"], "AS15169");
    }

    #[test]
    fn service_key_must_be_visible_ascii() {
        assert!(valid_service_key(TEST_KEY));
        assert!(valid_service_key(&format!("{}!", "a".repeat(31))));
        assert!(!valid_service_key(&"a".repeat(31)));
        assert!(!valid_service_key(&format!("{} ", "a".repeat(31))));
        assert!(!valid_service_key(&format!("{}\n", "a".repeat(31))));
        assert!(!valid_service_key(&format!("{}é", "a".repeat(31))));
    }

    #[test]
    fn rejected_payloads_and_divergent_ip() {
        let ip = parse_public("8.8.8.8").unwrap();
        assert!(is_rejected_payload(
            &json!({"ip":"8.8.8.8","error":"bad"}),
            ip
        ));
        assert!(is_rejected_payload(
            &json!({"ip":"8.8.8.8","bogon":true}),
            ip
        ));
        assert!(is_rejected_payload(
            &json!({"ip":"8.8.8.8","is_bogon":true}),
            ip
        ));
        assert!(is_rejected_payload(&json!({"ip":"1.1.1.1"}), ip));
        assert!(!is_rejected_payload(
            &json!({"ip":"8.8.8.8","bogon":false,"is_bogon":false}),
            ip
        ));
    }

    #[derive(Clone, Default)]
    struct MockState {
        hits: Arc<Mutex<HashMap<String, usize>>>,
    }

    impl MockState {
        async fn hit(&self, ip: &str) {
            *self.hits.lock().await.entry(ip.to_owned()).or_default() += 1;
        }

        async fn hits(&self, ip: &str) -> usize {
            self.hits.lock().await.get(ip).copied().unwrap_or(0)
        }
    }

    fn chunked_response(chunks: Vec<Bytes>) -> Response {
        let stream =
            futures_util::stream::iter(chunks.into_iter().map(Ok::<Bytes, std::io::Error>));
        Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from_stream(stream))
            .unwrap()
    }

    async fn mock_upstream(State(state): State<MockState>, Path(ip): Path<String>) -> Response {
        state.hit(&ip).await;
        match ip.as_str() {
            "8.8.8.8" => Json(json!({
                "ip": ip,
                "as": {
                    "asn": "AS15169",
                    "name": "Google LLC",
                    "domain": "google.com",
                    "type": "hosting"
                },
                "geo": {
                    "country_code": "US",
                    "region": "California",
                    "city": "Mountain View"
                },
                "mobile": {"name": "Carrier"},
                "is_anonymous": false,
                "is_hosting": true,
                "is_mobile": false,
                "is_anycast": false,
                "anonymous": {
                    "is_vpn": true,
                    "is_proxy": false,
                    "is_tor": false,
                    "is_relay": false,
                    "is_res_proxy": false,
                    "name": "Service",
                    "last_seen": "2026-01-01",
                    "percent_days_seen": 42
                },
                "bogon": false,
                "is_bogon": false
            }))
            .into_response(),
            "1.1.1.1" => (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({"error": "rate limited"})),
            )
                .into_response(),
            "9.9.9.9" => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "upstream failed"})),
            )
                .into_response(),
            "4.2.2.2" => Json(json!({"ip": ip, "error": "invalid"})).into_response(),
            "8.8.4.4" => Json(json!({"ip": ip, "bogon": true})).into_response(),
            "208.67.222.222" => Json(json!({"ip": ip, "is_bogon": true})).into_response(),
            "208.67.220.220" => Json(json!({"ip": "8.8.8.8"})).into_response(),
            "84.200.69.80" => Response::builder()
                .status(StatusCode::OK)
                .body(Body::from("not-json"))
                .unwrap(),
            "200.160.2.3" => {
                let mut body = format!(r#"{{"ip":"{ip}","pad":""#).into_bytes();
                let chunk = vec![b'a'; 300 * 1024];
                while body.len() <= MAX_RESPONSE_BYTES {
                    body.extend_from_slice(&chunk);
                }
                body.extend_from_slice(br#""}"#);
                chunked_response(
                    body.chunks(300 * 1024)
                        .map(Bytes::copy_from_slice)
                        .collect(),
                )
            }
            "200.160.2.4" => {
                let mut body = format!(r#"{{"ip":"{ip}","as":{{"asn":"AS64500"}}}}"#).into_bytes();
                body.resize(MAX_RESPONSE_BYTES, b' ');
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Body::from(body))
                    .unwrap()
            }
            _ => (StatusCode::NOT_FOUND, Json(json!({"error": "unexpected"}))).into_response(),
        }
    }

    struct TestServer {
        base: String,
        task: JoinHandle<()>,
    }

    impl TestServer {
        async fn start(router: Router) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let task = tokio::spawn(async move {
                axum::serve(listener, router).await.unwrap();
            });
            Self {
                base: format!("http://{addr}"),
                task,
            }
        }

        fn url(&self, path: &str) -> String {
            format!("{}{path}", self.base)
        }
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn start_harness() -> (TestServer, TestServer, reqwest::Client, MockState) {
        let mock_state = MockState::default();
        let mock_router = Router::new()
            .route("/lite/{ip}", get(mock_upstream))
            .with_state(mock_state.clone());
        let mock = TestServer::start(mock_router).await;

        let app = App {
            http: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(2))
                .timeout(Duration::from_secs(5))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
            token: "test-token".into(),
            key: TEST_KEY.into(),
            plan: "lite".into(),
            upstream_base: mock.base.clone().into(),
            cache: Cache::builder()
                .max_capacity(100)
                .time_to_live(Duration::from_secs(60))
                .build(),
            permits: Arc::new(Semaphore::new(4)),
        };
        let service = TestServer::start(router(app)).await;
        let client = reqwest::Client::new();
        (mock, service, client, mock_state)
    }

    fn auth_header() -> String {
        format!("Bearer {TEST_KEY}")
    }

    fn assert_no_store(response: &reqwest::Response) {
        assert_eq!(
            response
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|value| value.to_str().ok()),
            Some("no-store")
        );
    }

    #[tokio::test]
    async fn http_auth_cache_and_contract() {
        let (_mock, service, client, state) = start_harness().await;

        let response = client
            .get(service.url("/v1/ips/8.8.8.8"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_no_store(&response);
        assert_eq!(state.hits("8.8.8.8").await, 0);

        let response = client
            .get(service.url("/v1/ips/8.8.8.8"))
            .header(
                header::AUTHORIZATION,
                "Bearer wrong-key-0123456789abcdef0123456789",
            )
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_no_store(&response);
        assert_eq!(state.hits("8.8.8.8").await, 0);

        let response = client
            .get(service.url("/v1/ips/10.0.0.1"))
            .header(header::AUTHORIZATION, auth_header())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_no_store(&response);
        assert_eq!(state.hits("10.0.0.1").await, 0);

        for attempt in 0..2 {
            let response = client
                .get(service.url("/v1/ips/8.8.8.8"))
                .header(header::AUTHORIZATION, auth_header())
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_no_store(&response);
            let body: Value = response.json().await.unwrap();
            assert_eq!(body["ip"], "8.8.8.8");
            assert_eq!(body["plan"], "lite");
            assert_eq!(body["asn"], "AS15169");
            assert_eq!(body["as_name"], "Google LLC");
            assert_eq!(body["as_domain"], "google.com");
            assert_eq!(body["as_type"], "hosting");
            assert_eq!(body["country_code"], "US");
            assert_eq!(body["region"], "California");
            assert_eq!(body["city"], "Mountain View");
            assert_eq!(body["carrier"], "Carrier");
            assert_eq!(body["is_hosting"], true);
            assert_eq!(body["is_vpn"], true);
            assert_eq!(body["privacy_service"], "Service");
            assert_eq!(body["proxy_last_seen"], "2026-01-01");
            assert_eq!(body["proxy_percent_days_seen"], 42);
            assert!(body["observed_at"].as_str().is_some());
            assert_eq!(
                state.hits("8.8.8.8").await,
                1,
                "attempt {attempt} should use cache"
            );
        }

        let response = client.get(service.url("/healthz")).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().get(header::CACHE_CONTROL).is_none());
        assert_eq!(response.text().await.unwrap(), "ok");
    }

    #[tokio::test]
    async fn http_upstream_failures_are_not_cached_or_interpreted_as_clean() {
        let (_mock, service, client, state) = start_harness().await;

        let cases = [
            ("1.1.1.1", StatusCode::SERVICE_UNAVAILABLE, 2),
            ("9.9.9.9", StatusCode::BAD_GATEWAY, 2),
            ("4.2.2.2", StatusCode::BAD_GATEWAY, 1),
            ("8.8.4.4", StatusCode::BAD_GATEWAY, 1),
            ("208.67.222.222", StatusCode::BAD_GATEWAY, 1),
            ("208.67.220.220", StatusCode::BAD_GATEWAY, 1),
            ("84.200.69.80", StatusCode::BAD_GATEWAY, 1),
        ];

        for (ip, expected_status, calls) in cases {
            for _ in 0..calls {
                let response = client
                    .get(service.url(&format!("/v1/ips/{ip}")))
                    .header(header::AUTHORIZATION, auth_header())
                    .send()
                    .await
                    .unwrap();
                assert_eq!(
                    response.status(),
                    expected_status,
                    "unexpected status for {ip}"
                );
                assert_no_store(&response);
                let body: Value = response.json().await.unwrap();
                assert!(body.get("error").and_then(Value::as_str).is_some());
            }
            assert_eq!(
                state.hits(ip).await,
                calls,
                "unexpected upstream hit count for {ip}"
            );
        }
    }

    #[tokio::test]
    async fn http_body_limit_is_1_mib_inclusive_including_chunked() {
        let (_mock, service, client, state) = start_harness().await;

        let response = client
            .get(service.url("/v1/ips/200.160.2.4"))
            .header(header::AUTHORIZATION, auth_header())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_no_store(&response);
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["ip"], "200.160.2.4");
        assert_eq!(body["asn"], "AS64500");
        assert_eq!(state.hits("200.160.2.4").await, 1);

        let response = client
            .get(service.url("/v1/ips/200.160.2.3"))
            .header(header::AUTHORIZATION, auth_header())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert_no_store(&response);
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["error"], "provider lookup failed");
        assert_eq!(state.hits("200.160.2.3").await, 1);
    }
}
