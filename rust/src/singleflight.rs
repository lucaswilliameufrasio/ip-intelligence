use crate::provider::Failure;
use futures_util::future::{BoxFuture, FutureExt, Shared};
use serde_json::Value;
use std::sync::atomic::{AtomicU64, Ordering};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
};

type Lookup = Result<Value, Failure>;
type Flight = Arc<Shared<BoxFuture<'static, Lookup>>>;

struct Entry {
    flight: Flight,
    waiters: usize,
}

#[derive(Clone, Default)]
pub(crate) struct SingleFlight(Arc<Mutex<HashMap<IpAddr, Entry>>>);

struct Lease<'a> {
    group: &'a SingleFlight,
    ip: IpAddr,
    flight: Flight,
    completed: bool,
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        let mut flights = self.group.0.lock().unwrap_or_else(|e| e.into_inner());
        // Count departures inside the lock, including concurrent cancellations.
        let Some(entry) = flights.get_mut(&self.ip) else {
            return;
        };
        if !Arc::ptr_eq(&entry.flight, &self.flight) {
            return;
        }
        entry.waiters -= 1;
        if self.completed || entry.waiters == 0 {
            flights.remove(&self.ip);
        }
    }
}

impl SingleFlight {
    pub(crate) async fn run(
        &self,
        ip: IpAddr,
        followers: &AtomicU64,
        lookup: impl Future<Output = Lookup> + Send + 'static,
    ) -> Lookup {
        let flight = {
            let mut flights = self.0.lock().unwrap_or_else(|e| e.into_inner());
            let entry = flights.entry(ip).or_insert_with(|| Entry {
                flight: Arc::new(lookup.boxed().shared()),
                waiters: 0,
            });
            if entry.waiters > 0 {
                followers.fetch_add(1, Ordering::Relaxed);
            }
            entry.waiters += 1;
            entry.flight.clone()
        };
        let mut lease = Lease {
            group: self,
            ip,
            flight,
            completed: false,
        };
        let result = lease.flight.as_ref().clone().await;
        lease.completed = true;
        result
    }
}

#[tokio::test]
async fn last_disconnect_releases_pending_work() {
    let group = SingleFlight::default();
    let ip = "8.8.8.8".parse().unwrap();
    let followers = AtomicU64::default();
    let mut pending = Box::pin(group.run(ip, &followers, std::future::pending()));
    assert!(futures_util::poll!(&mut pending).is_pending());
    drop(pending);
    assert!(group.0.lock().unwrap().is_empty());
    assert_eq!(
        group.run(ip, &followers, async { Ok(Value::Null) }).await,
        Ok(Value::Null)
    );
}
