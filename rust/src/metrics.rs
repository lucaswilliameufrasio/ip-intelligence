use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

#[derive(Default)]
pub(crate) struct Metrics {
    pub completed: AtomicU64,
    pub rejected: AtomicU64,
    pub cache_hits: AtomicU64,
    pub coalesced: AtomicU64,
    pub attempts: AtomicU64,
    pub errors: AtomicU64,
    pub circuit_rejections: AtomicU64,
    pub openasn_lookups: AtomicU64,
    pub latency_us: AtomicU64,
}

impl Metrics {
    pub fn render(&self) -> String {
        use std::fmt::Write;
        let mut output = String::new();
        for (name, value) in [
            ("lookups", &self.completed),
            ("rate_limited", &self.rejected),
            ("cache_hits", &self.cache_hits),
            ("coalesced", &self.coalesced),
            ("provider_attempts", &self.attempts),
            ("lookup_errors", &self.errors),
            ("circuit_rejections", &self.circuit_rejections),
            ("openasn_lookups", &self.openasn_lookups),
        ] {
            writeln!(
                output,
                "# TYPE ipintel_{name}_total counter\nipintel_{name}_total {}",
                value.load(Relaxed)
            )
            .unwrap();
        }
        writeln!(output, "# TYPE ipintel_lookup_duration_seconds summary\nipintel_lookup_duration_seconds_sum {}\nipintel_lookup_duration_seconds_count {}",self.latency_us.load(Relaxed) as f64 / 1e6,self.completed.load(Relaxed)).unwrap();
        output
    }
}
