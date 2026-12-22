use std::{env, num::NonZeroU16, path::PathBuf};

pub(crate) struct Config {
    pub token: String,
    pub key: String,
    pub additional_keys: Vec<String>,
    pub requests_per_minute: u32,
    pub plan: String,
    pub ttl: u64,
    pub capacity: u64,
    pub concurrency: usize,
    pub listen: String,
    pub openasn_dir: Option<PathBuf>,
}

pub(crate) fn valid_service_key(key: &str) -> bool {
    key.len() >= 32 && key.bytes().all(|byte| byte.is_ascii_graphic())
}

fn address(listen: Option<String>, port: Option<String>) -> Result<String, &'static str> {
    if let Some(addr) = listen {
        return Ok(addr);
    }
    if let Some(port) = port {
        let port = port.parse::<NonZeroU16>().map_err(|_| "invalid PORT")?;
        return Ok(format!("0.0.0.0:{port}"));
    }
    Ok("127.0.0.1:8080".into())
}

impl Config {
    pub fn load() -> Result<Self, &'static str> {
        let token = env::var("IPINFO_TOKEN").unwrap_or_default();
        if token.trim().is_empty() {
            return Err("IPINFO_TOKEN required");
        }
        let key = env::var("SERVICE_API_KEY").unwrap_or_default();
        if !valid_service_key(&key) {
            return Err("SERVICE_API_KEY requires at least 32 visible ASCII characters");
        }
        let additional_keys: Vec<String> =
            serde_json::from_str(&env::var("ADDITIONAL_API_KEYS").unwrap_or_else(|_| "[]".into()))
                .map_err(|_| "invalid ADDITIONAL_API_KEYS")?;
        if additional_keys.len() > 100
            || additional_keys.iter().enumerate().any(|(i, k)| {
                !valid_service_key(k) || k == &key || additional_keys[..i].contains(k)
            })
        {
            return Err("expected at most 100 distinct additional keys");
        }
        let requests_per_minute = env::var("REQUESTS_PER_MINUTE")
            .unwrap_or_else(|_| "600".into())
            .parse()
            .ok()
            .filter(|n| *n > 0)
            .ok_or("invalid REQUESTS_PER_MINUTE")?;
        let plan = env::var("IPINFO_PLAN").unwrap_or_else(|_| "lite".into());
        if !matches!(plan.as_str(), "lite" | "core" | "plus" | "max") {
            return Err("invalid IPINFO_PLAN");
        }
        let ttl = env::var("CACHE_TTL_SECONDS")
            .unwrap_or_else(|_| "21600".into())
            .parse()
            .ok()
            .filter(|v| (1..=31_536_000_000_u64).contains(v))
            .ok_or("invalid CACHE_TTL_SECONDS")?;
        let capacity = env::var("CACHE_MAX_ENTRIES")
            .unwrap_or_else(|_| "50000".into())
            .parse()
            .ok()
            .filter(|v| *v > 0)
            .ok_or("invalid CACHE_MAX_ENTRIES")?;
        let concurrency = env::var("MAX_CONCURRENT_LOOKUPS")
            .unwrap_or_else(|_| "16".into())
            .parse()
            .ok()
            .filter(|v| (1..=1024).contains(v))
            .ok_or("invalid MAX_CONCURRENT_LOOKUPS")?;
        let listen = address(env::var("LISTEN_ADDR").ok(), env::var("PORT").ok())?;
        let openasn_dir = env::var_os("OPENASN_DIR")
            .filter(|dir| !dir.is_empty())
            .map(PathBuf::from);
        Ok(Self {
            token,
            key,
            additional_keys,
            requests_per_minute,
            plan,
            ttl,
            capacity,
            concurrency,
            listen,
            openasn_dir,
        })
    }
}

#[test]
fn port_precedence() {
    assert_eq!(address(None, None).unwrap(), "127.0.0.1:8080");
    assert_eq!(address(None, Some("9000".into())).unwrap(), "0.0.0.0:9000");
    assert_eq!(
        address(Some("[::]:8081".into()), Some("9000".into())).unwrap(),
        "[::]:8081"
    );
    assert!(address(None, Some("0".into())).is_err());
}
