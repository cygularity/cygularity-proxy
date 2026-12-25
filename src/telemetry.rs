//! Telemetry: batched upload of sanitized events, with a disk spool so
//! nothing blocks and nothing is lost while the control plane is unreachable.

use std::fs;
use std::io::{BufRead, BufReader};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};

use crate::cache::Cache;
use crate::cloud::{CloudClient, UploadError};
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
    overflow: Option<SpoolSink>,
}

impl EventSink for ChannelSink {
    fn emit(&self, ev: &SanitizedEvent) {
        if self.tx.try_send(ev.clone()).is_err()
            && let Some(spool) = &self.overflow
        {
            spool.emit(ev);
        }
    }
}

/// Appends to the spool. Opens it for every event, under the spool lock: a file
/// kept open could be claimed, read and deleted by an uploader before the write.
pub struct SpoolSink(Cache);

impl EventSink for SpoolSink {
    fn emit(&self, ev: &SanitizedEvent) {
        self.0.with_spool_lock(|| {
            if let Ok(s) = JsonlFileSink::open(&self.0.spool_path(), Some(SPOOL_MAX_BYTES)) {
                s.emit(ev);
            }
        });
    }
}

pub fn spool_sink(cache: &Cache) -> SpoolSink {
    SpoolSink(cache.clone())
}

pub fn channel(cache: Option<&Cache>) -> (ChannelSink, mpsc::Receiver<SanitizedEvent>) {
    let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
    (
        ChannelSink {
            tx,
            overflow: cache.map(spool_sink),
        },
        rx,
    )
}

fn spool_events(cache: Option<&Cache>, events: &[SanitizedEvent]) {
    if let Some(sink) = cache.map(spool_sink) {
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
        match tokio::time::timeout_at(deadline, upload(&client, &rest[..n])).await {
            Ok(Upload {
                failed_at: None, ..
            }) => rest = &rest[n..],
            Ok(Upload {
                failed_at: Some(i), ..
            }) => {
                rest = &rest[i..];
                break;
            }
            Err(_) => break,
        }
    }
    spool_events(cache.as_ref(), rest);
}

async fn flush(client: &CloudClient, cache: Option<&Cache>, buf: &mut Vec<SanitizedEvent>) {
    if let Some(i) = upload(client, buf).await.failed_at {
        spool_events(cache, &buf[i..]);
    }
    buf.clear();
}

/// Result of [`upload`]: how many events were accepted or dropped, and where
/// a transient failure stopped it (events from that index were not sent).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Upload {
    pub sent: usize,
    pub dropped: usize,
    pub failed_at: Option<usize>,
}

/// Upload one batch. If the control plane refuses the batch itself (e.g. an
/// older backend that does not know a new `protocol`), retry event by event
/// and drop only the events refused on their own, so one bad event can never
/// block the spool behind it.
pub async fn upload(client: &CloudClient, events: &[SanitizedEvent]) -> Upload {
    let status = match client.post_events(events).await {
        Ok(()) => {
            return Upload {
                sent: events.len(),
                ..Upload::default()
            };
        }
        Err(UploadError::Transient(_)) => {
            return Upload {
                failed_at: Some(0),
                ..Upload::default()
            };
        }
        Err(UploadError::Rejected(status)) => status,
    };
    let mut out = Upload::default();
    if events.len() == 1 {
        out.dropped = 1;
    } else {
        for (i, ev) in events.iter().enumerate() {
            match client.post_events(std::slice::from_ref(ev)).await {
                Ok(()) => out.sent += 1,
                Err(UploadError::Rejected(_)) => out.dropped += 1,
                Err(UploadError::Transient(_)) => {
                    out.failed_at = Some(i);
                    break;
                }
            }
        }
    }
    if out.dropped > 0 {
        eprintln!(
            "[cygularity] warning: the control plane refused {} event(s) (HTTP {status}); dropped them. \
             If this persists, the dashboard may be older than this proxy.",
            out.dropped
        );
    }
    out
}

/// Upload spooled events in batches. Stops at the first transient failure
/// and puts the unsent remainder back in the spool. Events the control plane
/// refuses outright are dropped (see [`upload`]). Returns the number accepted.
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
            let u = upload(client, &rest[..n]).await;
            sent += u.sent;
            match u.failed_at {
                None => rest = &rest[n..],
                Some(i) => {
                    rest = &rest[i..];
                    failed = true;
                }
            }
        }
        if !rest.is_empty() {
            spool_events(Some(cache), rest);
        }
        let _ = fs::remove_file(&path);
    }
    if failed || sent > 0 {
        cache.set_upload_failed(failed);
    }
    sent
}
