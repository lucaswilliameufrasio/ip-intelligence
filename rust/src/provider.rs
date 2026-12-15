use crate::ip::parse_public;
use crate::{limits::Circuit, metrics::Metrics};
use serde_json::{Value, json};
use std::{net::IpAddr, sync::Arc, time::Duration};
use std::{
    sync::{Mutex, atomic::Ordering::Relaxed},
    time::Instant,
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::sync::Semaphore;
pub(crate) const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
#[derive(Clone)]
pub(crate) struct Provider {
    http: reqwest::Client,
    token: Arc<str>,
    plan: Arc<str>,
    upstream_base: Arc<str>,
    permits: Arc<Semaphore>,
    circuit: Arc<Mutex<Circuit>>,
    metrics: Arc<Metrics>,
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

pub(crate) fn normalize(v: &Value, ip: IpAddr, plan: &str) -> Value {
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

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Failure {
    CircuitOpen,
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

pub(crate) fn is_rejected_payload(v: &Value, ip: IpAddr) -> bool {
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

impl Provider {
    pub(crate) fn new(
        token: String,
        plan: String,
        base: &str,
        concurrency: usize,
        metrics: Arc<Metrics>,
    ) -> Result<Self, reqwest::Error> {
        Ok(Self {
            http: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(2))
                .timeout(Duration::from_secs(5))
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            token: token.into(),
            plan: plan.into(),
            upstream_base: base.into(),
            permits: Arc::new(Semaphore::new(concurrency)),
            circuit: Arc::default(),
            metrics,
        })
    }
    pub(crate) async fn fetch(&self, ip: IpAddr) -> Result<Value, Failure> {
        let _permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| Failure::Busy)?;
        let generation = self
            .circuit
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .enter(Instant::now())
            .ok_or_else(|| {
                self.metrics.circuit_rejections.fetch_add(1, Relaxed);
                Failure::CircuitOpen
            })?;
        let result = self.request(ip).await;
        self.circuit
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .finish(
                generation,
                matches!(result, Err(Failure::Upstream | Failure::RateLimited)),
                Instant::now(),
            );
        result
    }

    async fn request(&self, ip: IpAddr) -> Result<Value, Failure> {
        let endpoint = if self.plan.as_ref() == "lite" {
            "lite"
        } else {
            "lookup"
        };
        let send = || {
            self.metrics.attempts.fetch_add(1, Relaxed);
            self.http
                .get(format!(
                    "{}/{endpoint}/{ip}",
                    self.upstream_base.trim_end_matches('/')
                ))
                .basic_auth(self.token.as_ref(), Some(""))
                .send()
        };
        let response = match send().await {
            Ok(r) if !r.status().is_server_error() || r.headers().contains_key("retry-after") => r,
            Err(e) if !e.is_connect() => return Err(Failure::Upstream),
            _ => {
                let jitter = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .subsec_nanos()
                    % 150;
                tokio::time::sleep(Duration::from_millis(50 + u64::from(jitter))).await;
                send().await.map_err(|_| Failure::Upstream)?
            }
        };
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
        Ok(normalize(&v, ip, &self.plan))
    }
}
