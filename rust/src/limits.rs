use std::{
    sync::Mutex,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

pub(crate) struct Consumers {
    keys: Vec<String>,
    windows: Mutex<Vec<(Instant, u32)>>,
    limit: u32,
}

impl Consumers {
    pub fn new(keys: Vec<String>, limit: u32) -> Self {
        Self {
            windows: Mutex::new(vec![(Instant::now(), 0); keys.len()]),
            keys,
            limit,
        }
    }

    pub fn identify(&self, supplied: &str) -> Option<usize> {
        let mut found = None;
        for (id, key) in self.keys.iter().enumerate() {
            if bool::from(supplied.as_bytes().ct_eq(key.as_bytes())) {
                found = Some(id);
            }
        }
        found
    }

    pub fn admit(&self, id: usize, now: Instant) -> bool {
        let mut windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        let window = &mut windows[id];
        if now.duration_since(window.0) >= Duration::from_secs(60) {
            *window = (now, 0);
        }
        if window.1 >= self.limit {
            return false;
        }
        window.1 += 1;
        true
    }
}

#[derive(Default)]
pub(crate) struct Circuit {
    failures: u8,
    until: Option<Instant>,
    generation: u64,
}

impl Circuit {
    pub fn enter(&mut self, now: Instant) -> Option<u64> {
        if let Some(until) = self.until {
            if now < until {
                return None;
            }
            // Reserve one recovery probe. A disconnected caller cannot wedge it.
            self.until = Some(now + Duration::from_secs(30));
            self.generation += 1;
        }
        Some(self.generation)
    }

    pub fn finish(&mut self, generation: u64, failed: bool, now: Instant) {
        if generation != self.generation {
            return;
        }
        if !failed {
            self.failures = 0;
            self.until = None;
            return;
        }
        self.failures += 1;
        if self.failures >= 5 {
            self.failures = 0;
            self.until = Some(now + Duration::from_secs(30));
            self.generation += 1;
        }
    }
}

#[test]
fn window_resets_after_a_minute() {
    let consumers = Consumers::new(vec!["fixture".into()], 1);
    let now = Instant::now();
    assert!(consumers.admit(0, now));
    assert!(!consumers.admit(0, now));
    assert!(consumers.admit(0, now + Duration::from_secs(60)));
}

#[test]
fn circuit_ignores_stale_results_and_allows_one_probe() {
    let now = Instant::now();
    let mut circuit = Circuit::default();
    for _ in 0..5 {
        let generation = circuit.enter(now).unwrap();
        circuit.finish(generation, true, now);
    }
    circuit.finish(0, false, now);
    assert!(circuit.enter(now).is_none());
    let later = now + Duration::from_secs(30);
    let probe = circuit.enter(later).unwrap();
    assert!(circuit.enter(later).is_none());
    circuit.finish(probe, false, later);
    assert!(circuit.enter(later).is_some());
}
