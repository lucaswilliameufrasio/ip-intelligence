use super::*;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Instant;

const CLIENTS: usize = 16;

async fn upstream(State(hits): State<Arc<AtomicUsize>>, Path(ip): Path<String>) -> Json<Value> {
    hits.fetch_add(1, Relaxed);
    tokio::time::sleep(Duration::from_millis(20)).await;
    Json(json!({"ip":ip,"asn":"AS64500","country_code":"BR"}))
}

fn rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let value = status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))?;
    value.split_whitespace().next()?.parse().ok()
}

async fn request(client: &reqwest::Client, service: &TestServer, ip: &str) -> Duration {
    let url = service.url(&format!("/v1/ips/{ip}"));
    let start = Instant::now();
    let response = client.get(url).bearer_auth(TEST_KEY).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let record: Value = response.json().await.unwrap();
    assert_eq!(record["ip"], ip);
    start.elapsed()
}

async fn measure(warm: bool, rounds: usize, iterations: usize) {
    let hits = Arc::new(AtomicUsize::default());
    let mock = TestServer::start(
        Router::new()
            .route("/lite/{ip}", get(upstream))
            .with_state(hits.clone()),
    )
    .await;
    let app = test_app(&mock.base);
    let metrics = app.metrics.clone();
    let service = TestServer::start(router(app)).await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let ips: Vec<_> = (1..=rounds).map(|i| format!("45.0.1.{i}")).collect();
    if warm {
        for ip in &ips {
            request(&client, &service, ip).await;
        }
        assert_eq!(hits.swap(0, Relaxed), rounds);
    }
    let start = Instant::now();
    let mut samples = Vec::new();
    for ip in &ips {
        let workers = (0..CLIENTS).map(|_| async {
            let mut times = Vec::new();
            for _ in 0..iterations {
                times.push(request(&client, &service, ip).await);
            }
            times
        });
        for times in futures_util::future::join_all(workers).await {
            samples.extend(times);
        }
    }
    let elapsed = start.elapsed().as_secs_f64();
    samples.sort_unstable();
    let count = samples.len();
    let percentile = |p: usize| samples[(count * p).div_ceil(100) - 1].as_secs_f64() * 1000.0;
    let upstream = hits.load(Relaxed);
    let followers = metrics.coalesced.load(Relaxed);
    println!(
        "warm={warm} n={count} rps={:.0} p50={:.3}ms p95={:.3}ms p99={:.3}ms provider={upstream} followers={followers} rss_kib={:?}",
        count as f64 / elapsed,
        percentile(50),
        percentile(95),
        percentile(99),
        rss_kib()
    );
    assert_eq!(count, rounds * CLIENTS * iterations);
    assert_eq!(upstream, if warm { 0 } else { rounds });
    if !warm {
        assert!(followers > 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "local release benchmark with a synthetic provider"]
async fn local_load() {
    tokio::time::timeout(Duration::from_secs(8), async {
        measure(true, 12, 8).await;
        measure(false, 16, 1).await;
    })
    .await
    .expect("local load timed out");
}
