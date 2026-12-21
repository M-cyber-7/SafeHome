use serde::{Deserialize, Serialize};
use url::Url;

mod wire;
pub use wire::decode_json;

pub const DEFAULT_URL: &str = "http://127.0.0.1:8080";
pub const FRAME_LIMIT: usize = 256 * 1024;
pub type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Trust {
    Unknown,
    Trusted,
    Ignored,
    BlockedWatch,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Connection {
    Disconnected,
    Connecting,
    Live,
    Stale,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Gateway {
    pub ip: Option<String>,
    pub mac: Option<String>,
    pub status: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Status {
    pub version: String,
    pub last_scan_at: Option<String>,
    pub last_port_scan_at: Option<String>,
    pub scan_in_progress: bool,
    pub baseline_complete: bool,
    pub devices_total: u64,
    pub devices_online: u64,
    pub alerts_unacked: u64,
    pub gateway: Gateway,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OpenPort {
    pub port: u16,
    pub proto: String,
    pub service_hint: Option<String>,
    pub severity: Severity,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Device {
    pub mac: String,
    pub vendor: Option<String>,
    pub hostname: Option<String>,
    pub label: Option<String>,
    pub trust: Trust,
    pub is_randomized_mac: bool,
    pub device_type_hint: Option<String>,
    pub first_seen: String,
    pub last_seen: String,
    pub last_ip: Option<String>,
    pub online: bool,
    pub open_ports: Vec<OpenPort>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Port {
    pub device_mac: String,
    pub port: u16,
    pub proto: String,
    pub state: String,
    pub service_hint: Option<String>,
    pub severity: Severity,
    pub banner: Option<String>,
    pub first_seen: String,
    pub last_seen: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpHistory {
    pub ip: String,
    pub first_seen: String,
    pub last_seen: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceDetail {
    #[serde(flatten)]
    pub device: Device,
    pub ports: Vec<Port>,
    pub ip_history: Vec<IpHistory>,
    pub recent_alerts: Vec<Alert>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Alert {
    pub id: u64,
    pub created_at: String,
    pub severity: Severity,
    pub r#type: String,
    pub device_mac: Option<String>,
    pub title: String,
    pub message: String,
    pub acknowledged: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<u64>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Snapshot {
    pub connection: Connection,
    pub daemon_url: String,
    pub status: Option<Status>,
    pub devices: Vec<Device>,
    pub alerts: Vec<Alert>,
    pub last_updated_ms: Option<u64>,
    pub message: String,
}
impl Snapshot {
    pub fn empty(url: String) -> Self {
        Self {
            connection: Connection::Disconnected,
            daemon_url: url,
            status: None,
            devices: vec![],
            alerts: vec![],
            last_updated_ms: None,
            message: "Disconnected".into(),
        }
    }
}
pub fn validate_url(input: &str) -> Result<Url> {
    if input.len() > 2048 || input.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("Invalid daemon URL");
    }
    let mut url = Url::parse(input).map_err(|_| "Invalid daemon URL")?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || url.host().is_none()
    {
        return Err("Use a daemon origin without credentials, path or query");
    }
    if url.host_str() == Some("localhost") {
        url.set_host(Some("127.0.0.1"))
            .map_err(|_| "Invalid daemon host")?;
    }
    let loopback = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    };
    match url.scheme() {
        "https" => Ok(url),
        "http" if loopback => Ok(url),
        _ => Err("Use HTTPS or a local SSH tunnel"),
    }
}
pub fn validate_token(token: &str) -> Result<()> {
    let base = token.trim_end_matches('=');
    if token.len() > 4096
        || base.is_empty()
        || !base
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b))
    {
        return Err("Invalid bearer token");
    }
    Ok(())
}
pub fn validate_mac(mac: &str) -> Result<String> {
    if mac.len() != 17
        || !mac.bytes().enumerate().all(|(i, b)| {
            if i % 3 == 2 {
                b == b':'
            } else {
                b.is_ascii_hexdigit()
            }
        })
    {
        return Err("Invalid MAC address");
    }
    Ok(mac.to_ascii_lowercase())
}
pub fn validate_id(id: u64) -> Result<u64> {
    if id == 0 || id > i64::MAX as u64 {
        Err("Invalid ID")
    } else {
        Ok(id)
    }
}
#[derive(Debug, Deserialize)]
pub struct ScanStarted {
    pub kind: String,
    pub started_at: String,
}
#[derive(Debug, Deserialize)]
pub struct ScanFinished {
    pub kind: String,
    pub started_at: String,
    pub finished_at: String,
    pub hosts_found: u64,
    pub duration_ms: u64,
    pub error: Option<String>,
}
#[derive(Debug)]
pub enum Event {
    ScanStarted(ScanStarted),
    ScanFinished(ScanFinished),
    DeviceOnline(Device),
    DeviceOffline(Device),
    NewDevice(Device),
    AlertCreated(Alert),
    GatewayStatus(Gateway),
}
#[derive(Debug)]
pub enum SseItem {
    Heartbeat,
    Event { id: u64, payload: Box<Event> },
}
#[derive(Default)]
pub struct SseParser {
    line: Vec<u8>,
    size: usize,
    id: Option<u64>,
    name: Option<String>,
    data: String,
}
impl SseParser {
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<SseItem>> {
        let mut out = Vec::new();
        for &byte in bytes {
            self.size += 1;
            if self.size > FRAME_LIMIT {
                return Err("Event frame too large");
            }
            if byte != b'\n' {
                self.line.push(byte);
                continue;
            }
            let line = std::mem::take(&mut self.line);
            let line = line.strip_suffix(b"\r").unwrap_or(&line);
            let line = std::str::from_utf8(line).map_err(|_| "Invalid event encoding")?;
            if line.is_empty() {
                self.size = 0;
                if self.id.is_none() && self.name.is_none() && self.data.is_empty() {
                    continue;
                }
                let id = self.id.take().ok_or("Missing event ID")?;
                let name = self.name.take().ok_or("Missing event name")?;
                let data = std::mem::take(&mut self.data);
                let payload = decode_event(&name, &data)?;
                out.push(SseItem::Event {
                    id,
                    payload: Box::new(payload),
                });
            } else if line.starts_with(':') {
                out.push(SseItem::Heartbeat);
            } else {
                let (field, value) = line.split_once(':').unwrap_or((line, ""));
                let value = value.strip_prefix(' ').unwrap_or(value);
                match field {
                    "id" => {
                        if self.id.is_some() {
                            return Err("Duplicate event ID");
                        }
                        self.id =
                            Some(validate_id(value.parse().map_err(|_| "Invalid event ID")?)?);
                    }
                    "event" => {
                        if self.name.is_some() {
                            return Err("Duplicate event name");
                        }
                        self.name = Some(value.to_owned());
                    }
                    "data" => {
                        if !self.data.is_empty() {
                            self.data.push('\n');
                        }
                        self.data.push_str(value);
                    }
                    _ => {}
                }
            }
        }
        Ok(out)
    }
}
fn decode_event(name: &str, data: &str) -> Result<Event> {
    macro_rules! parse {
        ($variant:ident) => {
            decode_json(data.as_bytes(), None).map(Event::$variant)
        };
    }
    match name {
        "scan_started" => parse!(ScanStarted),
        "scan_finished" => parse!(ScanFinished),
        "device_online" => parse!(DeviceOnline),
        "device_offline" => parse!(DeviceOffline),
        "new_device" => parse!(NewDevice),
        "alert_created" => parse!(AlertCreated),
        "gateway_status" => parse!(GatewayStatus),
        _ => Err("Unknown event name"),
    }
}
#[derive(Debug, PartialEq, Eq)]
pub enum CursorAction {
    New,
    Gap,
    Duplicate,
    Reset,
}
#[derive(Default)]
pub struct Cursor {
    pub last: Option<u64>,
    first: bool,
}
impl Cursor {
    pub fn begin(&mut self) {
        self.first = true;
    }
    pub fn observe(&mut self, id: u64) -> CursorAction {
        let action = match self.last {
            Some(last) if self.first && id < last => CursorAction::Reset,
            Some(last) if id <= last => CursorAction::Duplicate,
            Some(last) if id > last.saturating_add(1) => CursorAction::Gap,
            _ => CursorAction::New,
        };
        self.first = false;
        if action != CursorAction::Duplicate {
            self.last = Some(id);
        }
        action
    }
}
#[derive(Default)]
pub struct Backoff {
    attempts: u32,
}
impl Backoff {
    pub fn reset(&mut self) {
        self.attempts = 0;
    }
    pub fn next_ms(&mut self, jitter_ms: u64) -> u64 {
        let delay = (1000u64 << self.attempts.min(5)).min(30_000);
        self.attempts = self.attempts.saturating_add(1);
        delay + jitter_ms.min(250)
    }
}
pub fn should_notify(alert: &Alert, high_water: &mut u64) -> bool {
    if alert.id <= *high_water {
        return false;
    }
    *high_water = alert.id;
    !alert.acknowledged && matches!(alert.severity, Severity::High | Severity::Critical)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validation() {
        assert!(validate_url(DEFAULT_URL).is_ok());
        assert!(validate_url("http://192.168.1.1").is_err());
        assert!(validate_url("https://user:secret@example.com").is_err());
        assert!(validate_url("https://example.com/api").is_err());
        assert!(validate_url("https://example.com:8443").is_ok());
        assert!(validate_token("abc-_=").is_ok());
        assert!(validate_token("abc\r\n").is_err());
        assert_eq!(
            validate_mac("AB:CD:EF:12:34:56"),
            Ok("ab:cd:ef:12:34:56".into())
        );
        assert!(validate_mac("../abc").is_err());
        assert!(validate_id(0).is_err());
    }
    #[test]
    fn incremental_event_and_heartbeat() {
        let input = ": ping\r\n\r\nid: 2\r\nevent: scan_started\r\ndata: {\"kind\":\"lan\",\"started_at\":\"é\"}\r\n\r\n";
        let mut parser = SseParser::default();
        let mut items = Vec::new();
        for byte in input.bytes() {
            items.extend(parser.push(&[byte]).expect("valid frame"));
        }
        assert!(matches!(items[0], SseItem::Heartbeat));
        assert!(
            matches!(&items[1], SseItem::Event { id: 2, payload } if matches!(payload.as_ref(), Event::ScanStarted(s) if s.started_at == "é"))
        );
    }
    #[test]
    fn alert_created_preserves_id_and_notification_policy() {
        let data = r#"{"id":42,"created_at":"2026-01-01T00:00:00Z","severity":"high","type":"NEW_DEVICE","device_mac":null,"title":"New device","message":"Detected","acknowledged":false}"#;
        let frame = format!("id: 7\nevent: alert_created\ndata: {data}\n\n");
        let items = SseParser::default()
            .push(frame.as_bytes())
            .expect("alert event");
        let SseItem::Event { id, payload } = &items[0] else {
            panic!("expected event")
        };
        assert_eq!(*id, 7);
        let Event::AlertCreated(alert) = payload.as_ref() else {
            panic!("expected alert_created")
        };
        assert_eq!(alert.id, 42);
        let mut high_water = 0;
        assert!(should_notify(alert, &mut high_water));
        assert!(!should_notify(alert, &mut high_water));
    }
    #[test]
    fn malformed_and_bounded() {
        assert!(SseParser::default().push(b"id: 0\n").is_err());
        assert!(SseParser::default()
            .push(b"id: 1\nevent: not_real\ndata: {}\n\n")
            .is_err());
        assert!(SseParser::default()
            .push(&vec![b'x'; FRAME_LIMIT + 1])
            .is_err());
    }
    #[test]
    fn reconnect_cursor_and_delay() {
        let mut cursor = Cursor::default();
        cursor.begin();
        assert_eq!(cursor.observe(1), CursorAction::New);
        assert_eq!(cursor.observe(1), CursorAction::Duplicate);
        assert_eq!(cursor.observe(3), CursorAction::Gap);
        cursor.begin();
        assert_eq!(cursor.observe(1), CursorAction::Reset);
        let mut b = Backoff::default();
        assert_eq!(b.next_ms(50), 1050);
        assert_eq!(b.next_ms(0), 2000);
        for _ in 0..10 {
            b.next_ms(0);
        }
        assert_eq!(b.next_ms(500), 30250);
        b.reset();
        assert_eq!(b.next_ms(0), 1000);
    }
}
