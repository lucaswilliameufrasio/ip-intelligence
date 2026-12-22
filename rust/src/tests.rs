use super::*;
#[path = "load_test.rs"]
mod load_test;
use crate::{
    config::valid_service_key,
    ip::parse_public,
    provider::{MAX_RESPONSE_BYTES, is_rejected_payload, normalize},
};
use axum::body::{Body, Bytes};
use axum::response::IntoResponse;
use axum::{
    Json, Router,
    extract::{Path, State},
    http::{StatusCode, header},
    response::Response,
    routing::get,
};
use serde_json::json;
use std::collections::HashMap;
use tokio::{net::TcpListener, sync::Mutex, task::JoinHandle};

const TEST_KEY: &str = "test-key-0123456789abcdef0123456789";

#[tokio::test]
async fn outage_stops_upstream_but_cached_lookups_still_work() {
    let (mock, _service, _client, state) = start_harness().await;
    let app = test_app(&mock.base);
    let cached = parse_public("8.8.8.8").unwrap();
    let limited = parse_public("1.1.1.1").unwrap();
    app.lookup(cached).await.unwrap();
    for _ in 0..5 {
        assert_eq!(app.lookup(limited).await, Err(Failure::RateLimited));
    }
    assert_eq!(app.lookup(limited).await, Err(Failure::CircuitOpen));
    app.lookup(cached).await.unwrap();
    assert_eq!(state.hits("1.1.1.1").await, 5);
    assert_eq!(state.hits("8.8.8.8").await, 1);
    let metrics = app.metrics.render();
    assert!(metrics.contains("ipintel_provider_attempts_total 6\n"));
    assert!(metrics.contains("ipintel_circuit_rejections_total 1\n"));
}

#[tokio::test]
async fn quotas_are_independent_and_metrics_are_restricted() {
    let other = "second-key-0123456789abcdef0123456789";
    let mut app = test_app("http://127.0.0.1:1");
    app.consumers = Arc::new(limits::Consumers::new(
        vec![TEST_KEY.into(), other.into()],
        1,
    ));
    let server = TestServer::start(router(app)).await;
    let client = reqwest::Client::new();
    for (key, status) in [(TEST_KEY, 400), (TEST_KEY, 429), (other, 400)] {
        let r = client
            .get(server.url("/v1/ips/invalid"))
            .bearer_auth(key)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), status);
    }
    let scrape = |key| client.get(server.url("/metrics")).bearer_auth(key).send();
    assert_eq!(scrape(other).await.unwrap().status(), 401);
    let metrics = scrape(TEST_KEY).await.unwrap().text().await.unwrap();
    assert!(metrics.contains("ipintel_rate_limited_total 1\n"));
    assert!(!metrics.contains(TEST_KEY));
    assert!(metrics.contains("ipintel_provider_attempts_total 0\n"));
}

#[tokio::test]
async fn overlapping_lookups_share_http_even_when_first_caller_leaves() {
    use tokio::sync::Notify;
    let hits = MockState::default();
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let upstream = Router::new().route(
        "/lite/{ip}",
        get({
            let hits = hits.clone();
            let started = started.clone();
            let release = release.clone();
            move |Path(ip): Path<String>| {
                let hits = hits.clone();
                let started = started.clone();
                let release = release.clone();
                async move {
                    hits.hit(&ip).await;
                    if ip == "8.8.8.8" && hits.hits(&ip).await == 1 {
                        started.notify_one();
                        release.notified().await;
                        return StatusCode::TOO_MANY_REQUESTS.into_response();
                    }
                    Json(json!({"ip":ip,"asn":"AS64500"})).into_response()
                }
            }
        }),
    );
    let mock = TestServer::start(upstream).await;
    let app = test_app(&mock.base);
    let ip = parse_public("8.8.8.8").unwrap();
    let mut leader = Box::pin(app.lookup(ip));
    tokio::select! {
        _ = started.notified() => {},
        result = &mut leader => panic!("unexpected first response: {result:?}"),
    }
    let mut follower = Box::pin(app.lookup(parse_public("::ffff:8.8.8.8").unwrap()));
    let mut another = Box::pin(app.lookup(ip));
    assert!(futures_util::poll!(&mut follower).is_pending());
    assert!(futures_util::poll!(&mut another).is_pending());
    drop(leader);
    assert!(app.lookup(parse_public("1.1.1.1").unwrap()).await.is_ok());
    release.notify_one();
    assert_eq!(follower.await, Err(Failure::RateLimited));
    assert_eq!(another.await, Err(Failure::RateLimited));
    assert!(app.metrics.render().contains("ipintel_coalesced_total 2\n"));
    assert_eq!(hits.hits("8.8.8.8").await, 1);
    assert!(app.lookup(ip).await.is_ok());
    assert!(app.lookup(ip).await.is_ok());
    assert_eq!(hits.hits("8.8.8.8").await, 2);
}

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
    let stream = futures_util::stream::iter(chunks.into_iter().map(Ok::<Bytes, std::io::Error>));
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

    let service = TestServer::start(router(test_app(&mock.base))).await;
    let client = reqwest::Client::new();
    (mock, service, client, mock_state)
}

fn test_app(base: &str) -> App {
    App::new(
        Config {
            token: "test-token".into(),
            key: TEST_KEY.into(),
            additional_keys: vec![],
            requests_per_minute: u32::MAX,
            plan: "lite".into(),
            ttl: 60,
            capacity: 100,
            concurrency: 4,
            listen: String::new(),
            openasn_dir: None,
        },
        base,
    )
    .unwrap()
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
        assert_eq!(body.get("openasn"), Some(&Value::Null));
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
            if ip == "9.9.9.9" { calls * 2 } else { calls },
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

#[tokio::test]
async fn openasn_enriches_lookups_and_answers_without_the_provider() {
    let (mock, disabled, client, state) = start_harness().await;
    let get = |url: String| client.get(url).bearer_auth(TEST_KEY).send();
    let response = get(disabled.url("/v1/ips/8.8.8.8/openasn")).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_no_store(&response);

    let dataset = openasn::tests::Dataset::sample();
    let mut app = test_app(&mock.base);
    app.openasn = Some(Arc::new(openasn::Db::open(&dataset.0).unwrap()));
    let metrics = app.metrics.clone();
    let service = TestServer::start(router(app)).await;

    // 9.9.9.9 fails upstream; the offline route must not depend on it.
    let response = get(service.url("/v1/ips/::ffff:9.9.9.9/openasn"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_no_store(&response);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["ip"], "9.9.9.9");
    assert_eq!(body["openasn"]["verdict"], "vpn");
    assert_eq!(state.hits("9.9.9.9").await, 0);
    let response = get(service.url("/v1/ips/9.9.9.9")).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);

    for _ in 0..2 {
        let body: Value = get(service.url("/v1/ips/8.8.8.8"))
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(body["asn"], "AS15169");
        assert_eq!(body["openasn"]["verdict"], "hosting");
        assert_eq!(body["openasn"]["sources"], json!(["x4b_dc"]));
    }
    assert_eq!(state.hits("8.8.8.8").await, 1);

    let url = service.url("/v1/ips/8.8.8.8/openasn");
    let response = client.get(url).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let response = get(service.url("/v1/ips/10.0.0.1/openasn")).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let metrics = metrics.render();
    assert!(metrics.contains("ipintel_openasn_lookups_total 1\n"));
    assert!(metrics.contains("ipintel_lookups_total 3\n"));
}
