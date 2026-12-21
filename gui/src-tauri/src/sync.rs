use crate::client::{DaemonClient, Data};
use netguard_client_core::{
    Alert, Backoff, Connection, Cursor, CursorAction, Event, Snapshot, SseItem, SseParser,
};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Notify;

pub type Cache = Arc<Mutex<Snapshot>>;
pub trait Sink: Clone + Send + Sync + 'static {
    fn publish(&self, snapshot: &Snapshot);
    fn alert(&self, alert: &Alert);
}
pub fn update(cache: &Cache, sink: &impl Sink, f: impl FnOnce(&mut Snapshot)) {
    if let Ok(mut guard) = cache.lock() {
        f(&mut guard);
        let snapshot = guard.clone();
        drop(guard);
        sink.publish(&snapshot);
    }
}
fn apply(cache: &Cache, sink: &impl Sink, data: Data, high_water: &mut u64) {
    *high_water = (*high_water).max(data.alerts.iter().map(|a| a.id).max().unwrap_or(0));
    update(cache, sink, |s| {
        s.status = Some(data.status);
        s.devices = data.devices;
        s.alerts = data.alerts;
        s.connection = Connection::Live;
        s.message = "Connected".into();
        s.last_updated_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok());
    });
}
pub async fn run(client: DaemonClient, cache: Cache, refresh: Arc<Notify>, sink: impl Sink) {
    let mut cursor = Cursor::default();
    let mut backoff = Backoff::default();
    let mut high_water = 0;
    loop {
        update(&cache, &sink, |s| {
            s.connection = if s.status.is_some() {
                Connection::Stale
            } else {
                Connection::Connecting
            };
            s.message = "Connecting to daemon".into();
        });
        let result = async {
            let mut response = client.events(cursor.last).await?;
            cursor.begin();
            let data = client.snapshot().await?;
            high_water = 0;
            apply(&cache, &sink, data, &mut high_water);
            let mut parser = SseParser::default();
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            let mut last_rx = tokio::time::Instant::now();
            let mut last_snapshot = last_rx;
            let mut dirty = false;
            loop {
                tokio::select! {
                    result = response.chunk() => {
                        let chunk = result.map_err(|_| "Event stream interrupted")?.ok_or("Event stream closed")?;
                        last_rx = tokio::time::Instant::now();
                        let items = match parser.push(&chunk) {
                            Ok(items) => items,
                            Err(error) => { cursor.last = None; return Err(error); }
                        };
                        for item in items {
                            backoff.reset();
                            if let SseItem::Event { id, payload } = item {
                                match cursor.observe(id) {
                                    CursorAction::Duplicate => continue,
                                    CursorAction::Gap | CursorAction::Reset => {
                                        high_water = 0;
                                        update(&cache, &sink, |s| { s.connection = Connection::Stale; s.message = "Refreshing after event gap".into(); });
                                        apply(&cache, &sink, client.snapshot().await?, &mut high_water);
                                        last_snapshot = tokio::time::Instant::now();
                                    }
                                    CursorAction::New => {
                                        if let Event::AlertCreated(alert) = *payload {
                                            if netguard_client_core::should_notify(&alert, &mut high_water) { sink.alert(&alert); }
                                        }
                                    }
                                }
                                dirty = true;
                            }
                        }
                    }
                    _ = refresh.notified() => { dirty = true; }
                    _ = tick.tick() => {
                        if last_rx.elapsed() > Duration::from_secs(45) { return Err("Event heartbeat timed out"); }
                        if dirty || last_snapshot.elapsed() >= Duration::from_secs(30) {
                            apply(&cache, &sink, client.snapshot().await?, &mut high_water);
                            last_snapshot = tokio::time::Instant::now();
                            dirty = false;
                        }
                    }
                }
            }
        }.await;
        let message = match result {
            Err(message) => message,
            Ok(()) => "Event stream closed",
        };
        update(&cache, &sink, |s| {
            s.connection = if s.status.is_some() {
                Connection::Stale
            } else {
                Connection::Disconnected
            };
            s.message = message.into();
        });
        tokio::time::sleep(Duration::from_millis(
            backoff.next_ms(fastrand::u64(0..=250)),
        ))
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[derive(Clone)]
    struct TestSink;
    impl Sink for TestSink {
        fn publish(&self, _: &Snapshot) {}
        fn alert(&self, _: &Alert) {}
    }

    #[tokio::test]
    async fn reconnects_to_mock_with_cursor_and_fresh_snapshot() {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("mock listener");
        let url = format!("http://{}", listener.local_addr().expect("local address"));
        let resumes = Arc::new(AtomicUsize::new(0));
        let snapshots = Arc::new(AtomicUsize::new(0));
        let server_resumes = resumes.clone();
        let server_snapshots = snapshots.clone();
        let server = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.expect("mock accept");
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    if socket.read_exact(&mut byte).await.is_err() {
                        break;
                    }
                    request.push(byte[0]);
                    assert!(request.len() < 8192);
                }
                let request = String::from_utf8(request).expect("request text");
                let request = request.to_ascii_lowercase();
                assert!(request.contains("authorization: bearer mock-token"));
                let (media, body) = if request.starts_with("get /api/events ") {
                    if request.contains("last-event-id: 1") {
                        server_resumes.fetch_add(1, Ordering::SeqCst);
                    }
                    ("text/event-stream", "id: 1\nevent: scan_started\ndata: {\"kind\":\"arp\",\"started_at\":\"2026-01-01T00:00:00Z\"}\n\n")
                } else if request.starts_with("get /api/status ") {
                    server_snapshots.fetch_add(1, Ordering::SeqCst);
                    (
                        "application/json",
                        r#"{"version":"1","last_scan_at":null,"last_port_scan_at":null,"scan_in_progress":false,"baseline_complete":true,"devices_total":0,"devices_online":0,"alerts_unacked":0,"gateway":{"ip":null,"mac":null,"status":"unknown"}}"#,
                    )
                } else {
                    assert!(
                        request.starts_with("get /api/devices?")
                            || request.starts_with("get /api/alerts?")
                    );
                    ("application/json", r#"{"items":[],"next_cursor":null}"#)
                };
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: {media}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                socket
                    .write_all(response.as_bytes())
                    .await
                    .expect("mock response");
            }
        });
        let client = DaemonClient::new(
            netguard_client_core::validate_url(&url).expect("valid mock URL"),
            "mock-token",
        )
        .expect("client");
        let cache = Arc::new(Mutex::new(Snapshot::empty(url)));
        let task = tokio::spawn(run(client, cache, Arc::new(Notify::new()), TestSink));
        let result = tokio::time::timeout(Duration::from_secs(8), async {
            while resumes.load(Ordering::SeqCst) == 0 || snapshots.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        task.abort();
        server.abort();
        assert!(result.is_ok(), "expected resume and second snapshot");
    }
}
