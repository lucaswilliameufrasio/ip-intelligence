mod config;
mod handlers;
mod ip;
mod limits;
mod metrics;
mod openasn;
mod provider;
mod router;
mod singleflight;
#[cfg(test)]
mod tests;

use config::Config;
use moka::future::Cache;
use provider::{Failure, Provider};
use router::router;
use serde_json::Value;
use singleflight::SingleFlight;
use std::{net::IpAddr, sync::Arc, time::Duration};

#[derive(Clone)]
struct App {
    consumers: Arc<limits::Consumers>,
    metrics: Arc<metrics::Metrics>,
    provider: Provider,
    cache: Cache<IpAddr, Value>,
    flights: SingleFlight,
    openasn: Option<Arc<openasn::Db>>,
}

impl App {
    fn new(config: Config, base: &str) -> Result<Self, reqwest::Error> {
        let metrics = Arc::new(metrics::Metrics::default());
        let mut keys = vec![config.key];
        keys.extend(config.additional_keys);
        Ok(Self {
            consumers: Arc::new(limits::Consumers::new(keys, config.requests_per_minute)),
            provider: Provider::new(
                config.token,
                config.plan,
                base,
                config.concurrency,
                metrics.clone(),
            )?,
            metrics,
            cache: Cache::builder()
                .max_capacity(config.capacity)
                .time_to_live(Duration::from_secs(config.ttl))
                .build(),
            flights: SingleFlight::default(),
            openasn: None,
        })
    }

    async fn lookup(&self, ip: IpAddr) -> Result<Value, Failure> {
        // Keep the group out of the future: an abandoned flight must not own itself.
        let provider = self.provider.clone();
        let cache = self.cache.clone();
        let metrics = self.metrics.clone();
        self.flights
            .run(ip, &self.metrics.coalesced, async move {
                if let Some(value) = cache.get(&ip).await {
                    metrics
                        .cache_hits
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return Ok(value);
                }
                let value = provider.fetch(ip).await?;
                cache.insert(ip, value.clone()).await;
                Ok(value)
            })
            .await
    }
}

pub async fn serve() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::load()?;
    let openasn = match &config.openasn_dir {
        Some(dir) => Some(Arc::new(openasn::Db::open(dir)?)),
        None => None,
    };
    let listener = tokio::net::TcpListener::bind(&config.listen).await?;
    let mut app = App::new(config, "https://api.ipinfo.io")?;
    app.openasn = openasn;
    axum::serve(listener, router(app))
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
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
