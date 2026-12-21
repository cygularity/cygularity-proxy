//! Telemetry: batched upload of sanitized events, with a disk spool so
//! nothing blocks and nothing is lost while the control plane is unreachable.

use std::fs;
use std::io::{BufRead, BufReader};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};

use crate::cache::Cache;
use crate::cloud::CloudClient;
use crate::event::SanitizedEvent;
use crate::sink::{EventSink, JsonlFileSink};

pub const BATCH_SIZE: usize = 20;
pub const BATCH_INTERVAL: Duration = Duration::from_secs(3);
/// Spool cap; beyond this, new events are dropped instead of filling the disk.
pub const SPOOL_MAX_BYTES: u64 = 8 * 1024 * 1024;
const CHANNEL_CAPACITY: usize = 1024;

/// Non-blocking sink feeding the in-process batcher; overflows go to the spool.
pub struct ChannelSink {
    tx: mpsc::Sender<SanitizedEvent>,
    overflow: Option<JsonlFileSink>,
}

impl EventSink for ChannelSink {
    fn emit(&self, ev: &SanitizedEvent) {
        if self.tx.try_send(ev.clone()).is_err() {
            if let Some(spool) = &self.overflow {
                spool.emit(ev);
            }
        }
    }
}

pub fn spool_sink(cache: &Cache) -> Option<JsonlFileSink> {
    JsonlFileSink::open(&cache.spool_path(), Some(SPOOL_MAX_BYTES)).ok()
}

pub fn channel(cache: Option<&Cache>) -> (ChannelSink, mpsc::Receiver<SanitizedEvent>) {
    let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
    (
        ChannelSink {
            tx,
            overflow: cache.and_then(spool_sink),
        },
        rx,
    )
}

fn spool_events(cache: Option<&Cache>, events: &[SanitizedEvent]) {
    if let Some(sink) = cache.and_then(spool_sink) {
        events.iter().for_each(|e| sink.emit(e));
    }
}

/// Upload every `BATCH_SIZE` events or every `BATCH_INTERVAL`, whichever is
/// first. Failed batches are spooled. On shutdown, pending events get one
/// short upload attempt and are spooled if it fails.
pub async fn run_batcher(
    mut rx: mpsc::Receiver<SanitizedEvent>,
    client: Arc<CloudClient>,
    cache: Option<Cache>,
    mut shutdown: oneshot::Receiver<()>,
) {
    let mut buf: Vec<SanitizedEvent> = Vec::with_capacity(BATCH_SIZE);
    let mut tick = tokio::time::interval(BATCH_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            maybe = rx.recv() => match maybe {
                Some(ev) => {
                    buf.push(ev);
                    if buf.len() >= BATCH_SIZE {
                        flush(&client, cache.as_ref(), &mut buf).await;
                    }
                }
                None => break,
            },
            _ = tick.tick() => {
                if !buf.is_empty() {
                    flush(&client, cache.as_ref(), &mut buf).await;
                }
            }
            _ = &mut shutdown => break,
        }
    }
    while let Ok(ev) = rx.try_recv() {
        buf.push(ev);
    }
    // Shutdown: upload what we can within ~2s (still in BATCH_SIZE chunks), spool the rest.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let mut rest: &[SanitizedEvent] = &buf;
    while !rest.is_empty() {
        let n = rest.len().min(BATCH_SIZE);
        match tokio::time::timeout_at(deadline, client.post_events(&rest[..n])).await {
            Ok(Ok(())) => rest = &rest[n..],
            _ => break,
        }
    }
    spool_events(cache.as_ref(), rest);
}

async fn flush(client: &CloudClient, cache: Option<&Cache>, buf: &mut Vec<SanitizedEvent>) {
    if client.post_events(buf).await.is_err() {
        spool_events(cache, buf);
    }
    buf.clear();
}

/// Upload spooled events in batches. Stops at the first failure and puts the
/// unsent remainder back in the spool. Returns the number uploaded.
pub async fn flush_spool(client: &CloudClient, cache: &Cache) -> usize {
    let mut sent = 0;
    let claimed = cache.claim_spool();
    let mut failed = false;
    for path in claimed {
        let events: Vec<SanitizedEvent> = match fs::File::open(&path) {
            Ok(f) => BufReader::new(f)
                .lines()
                .map_while(Result::ok)
                .filter_map(|l| serde_json::from_str(&l).ok())
                .collect(),
            Err(_) => continue,
        };
        let mut rest: &[SanitizedEvent] = &events;
        while !failed && !rest.is_empty() {
            let n = rest.len().min(BATCH_SIZE);
            if client.post_events(&rest[..n]).await.is_ok() {
                sent += n;
                rest = &rest[n..];
            } else {
                failed = true;
            }
        }
        if !rest.is_empty() {
            spool_events(Some(cache), rest);
        }
        let _ = fs::remove_file(&path);
    }
    sent
}
