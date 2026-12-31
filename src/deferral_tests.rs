//! Yadgar task 317: a run of deferred ticks logs one WARN, not one per tick.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tonic::transport::channel::Change;
use tonic::transport::Endpoint;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Metadata, Subscriber};

use crate::connect::{Peer, Target};
use crate::resolve::refresh;
use crate::{REQUEST_TIMEOUT, RERESOLVE};

type Logged = Arc<Mutex<Vec<(Level, String)>>>;

/// A subscriber that keeps every event's level and its fields as text.
struct Capture(Logged);

struct Text(String);

impl Visit for Text {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!("{}={value:?} ", field.name()));
    }
}

impl Subscriber for Capture {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &Event<'_>) {
        let mut text = Text(String::new());
        event.record(&mut text);
        self.0
            .lock()
            .unwrap()
            .push((*event.metadata().level(), text.0));
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

fn pods(generation: u8) -> BTreeSet<SocketAddr> {
    BTreeSet::from([
        SocketAddr::from(([10, 0, generation, 1], 50051)),
        SocketAddr::from(([10, 0, generation, 2], 50051)),
    ])
}

/// Run `refresh` against a channel too full for the diff, for `idle` of paused
/// time, then free the room and run `after` more. Return what was logged.
fn run(idle: Duration, after: Duration) -> Vec<(Level, String)> {
    let logged: Logged = Arc::default();
    tracing::subscriber::with_default(Capture(logged.clone()), || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .expect("a current-thread runtime")
            .block_on(async {
                // Room for four, one taken: a two-pod rollout (four changes)
                // does not fit.
                let (tx, mut rx) = tokio::sync::mpsc::channel::<Change<Peer, Endpoint>>(4);
                tx.send(Change::Remove(Peer::Unresolved)).await.unwrap();
                let target = Target {
                    host: "task-db".to_string(),
                    port: 50051,
                    tls: None,
                    request_timeout: REQUEST_TIMEOUT,
                };
                let looping = tokio::spawn(refresh(target, pods(0), false, tx, |_h, _p| {
                    std::future::ready(Ok(pods(1)))
                }));
                tokio::time::sleep(idle).await;
                while rx.try_recv().is_ok() {}
                tokio::time::sleep(after).await;
                looping.abort();
            });
    });
    let out = logged.lock().unwrap().clone();
    out
}

fn at(logged: &[(Level, String)], level: Level) -> Vec<&String> {
    logged
        .iter()
        .filter(|(l, _)| *l == level)
        .map(|(_, t)| t)
        .collect()
}

#[test]
fn a_run_of_deferred_ticks_warns_once_and_recovery_says_so() {
    let logged = run(RERESOLVE * 5 + Duration::from_secs(1), RERESOLVE * 2);
    let warns = at(&logged, Level::WARN);
    assert_eq!(warns.len(), 1, "one WARN for the whole run: {warns:?}");
    assert!(
        warns[0].contains("room="),
        "the WARN names the room: {warns:?}"
    );
    let debugs = at(&logged, Level::DEBUG);
    assert_eq!(
        debugs.len(),
        4,
        "the other four ticks log at debug: {debugs:?}"
    );
    assert!(
        debugs[3].contains("ticks=5"),
        "the debug line carries the count: {debugs:?}"
    );
    let infos: Vec<_> = logged
        .iter()
        .filter(|(l, t)| *l == Level::INFO && t.contains("deferred ticks"))
        .collect();
    assert_eq!(infos.len(), 1, "one recovery INFO: {logged:?}");
    assert!(
        infos[0].1.contains("ticks=5"),
        "the INFO carries the ticks: {infos:?}"
    );
    assert!(
        infos[0].1.contains("secs="),
        "the INFO carries the duration: {infos:?}"
    );
}

#[test]
fn a_run_that_outlasts_ten_minutes_warns_again_once() {
    // Ticks at 5 s steps over 700 s: WARN at 5 s, again at 605 s, nothing else.
    let logged = run(Duration::from_secs(700), RERESOLVE);
    assert_eq!(at(&logged, Level::WARN).len(), 2, "{logged:?}");
}
