//! Defensive validation of JSON received from the configured daemon.
use crate::{validate_id, validate_mac, Result};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::net::Ipv4Addr;

const MAX_SAFE_JS_ID: u64 = 9_007_199_254_740_991;
const MAX_ITEMS: usize = 200;

fn display_char(c: char) -> bool {
    !c.is_control()
        && !matches!(
            c,
            '\u{00ad}' | '\u{061c}' | '\u{06dd}' | '\u{070f}' |
            '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{180e}' |
            '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' |
            '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}' |
            '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' |
            '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' |
            '\u{e0001}' | '\u{e0020}'..='\u{e007f}'
        )
}

fn clean_text(text: &mut String, limit: usize, secret: Option<&str>) {
    text.retain(display_char);
    if let Some(token) = secret.filter(|token| !token.is_empty()) {
        *text = text.replace(token, "[REDACTED]");
    }
    if let Some((end, _)) = text.char_indices().nth(limit) {
        text.truncate(end);
    }
}

fn sanitize(value: &mut Value, field: &str, secret: Option<&str>) -> Result<()> {
    match value {
        Value::Array(items) => {
            if items.len() > MAX_ITEMS {
                return Err("Daemon list exceeds client limit");
            }
            for item in items {
                sanitize(item, "", secret)?;
            }
        }
        Value::Object(fields) => {
            for (key, item) in fields {
                sanitize(item, key, secret)?;
            }
        }
        Value::String(text) => match field {
            "mac" | "device_mac" => *text = validate_mac(text)?,
            "ip" | "last_ip" => {
                *text = text
                    .parse::<Ipv4Addr>()
                    .map_err(|_| "Invalid IPv4 address")?
                    .to_string();
            }
            "proto" if !matches!(text.as_str(), "tcp" | "udp") => {
                return Err("Invalid port protocol")
            }
            "state" if !matches!(text.as_str(), "open" | "closed") => {
                return Err("Invalid port state")
            }
            "status" if !matches!(text.as_str(), "ok" | "suspect" | "unknown") => {
                return Err("Invalid gateway status")
            }
            "title" | "message" | "error" => clean_text(text, 4096, secret),
            "vendor" | "hostname" | "label" | "device_type_hint" | "service_hint" | "version" => {
                clean_text(text, 256, secret);
            }
            "banner" => clean_text(text, 128, secret),
            "type" | "first_seen" | "last_seen" | "last_scan_at" | "last_port_scan_at"
            | "created_at" | "started_at" | "finished_at" => clean_text(text, 64, secret),
            _ => clean_text(text, 64, None),
        },
        Value::Number(number) if field == "id" => {
            let id = number.as_u64().ok_or("Invalid alert ID")?;
            if id == 0 || id > MAX_SAFE_JS_ID {
                return Err("Alert ID cannot be represented safely by the renderer");
            }
        }
        Value::Number(number) if field == "next_cursor" => {
            validate_id(number.as_u64().ok_or("Invalid list cursor")?)?;
        }
        Value::Number(number)
            if field == "port"
                && !number
                    .as_u64()
                    .is_some_and(|port| (1..=65535).contains(&port)) =>
        {
            return Err("Invalid port");
        }
        _ => {}
    }
    Ok(())
}

/// Preserve wire DTO shapes, validate identities and bound/sanitize display text before IPC.
/// HTML punctuation stays literal and must still be rendered using text bindings.
pub fn decode_json<T: DeserializeOwned>(bytes: &[u8], secret: Option<&str>) -> Result<T> {
    let mut value: Value = serde_json::from_slice(bytes).map_err(|_| "Invalid daemon JSON")?;
    sanitize(&mut value, "", secret)?;
    serde_json::from_value(value).map_err(|_| "Invalid daemon response")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_text_is_bounded_and_credentials_are_redacted() {
        let value = serde_json::json!({
            "hostname": "<img>\u{202e}name\0",
            "label": "mock-to\u{200b}ken",
            "banner": "x".repeat(300),
            "message": "token mock-token"
        });
        let bytes = serde_json::to_vec(&value).expect("fixture");
        let decoded: Value = decode_json(&bytes, Some("mock-token")).expect("safe document");
        assert_eq!(decoded["hostname"], "<img>name");
        assert_eq!(decoded["label"], "[REDACTED]");
        assert_eq!(decoded["banner"].as_str().expect("banner").len(), 128);
        assert_eq!(decoded["message"], "token [REDACTED]");
    }

    #[test]
    fn invalid_identity_and_oversized_list_fail_closed() {
        for payload in [
            br#"{"mac":"../evil"}"#.as_slice(),
            br#"{"ip":"example.com"}"#.as_slice(),
            br#"{"id":9007199254740992}"#.as_slice(),
            br#"{"port":0}"#.as_slice(),
        ] {
            assert!(decode_json::<Value>(payload, None).is_err());
        }
        let bytes = serde_json::to_vec(&vec![0; 201]).expect("fixture");
        assert!(decode_json::<Value>(&bytes, None).is_err());
        let decoded: Value = decode_json(br#"{"mac":"AB:CD:EF:12:34:56"}"#, None).expect("MAC");
        assert_eq!(decoded["mac"], "ab:cd:ef:12:34:56");
    }
}
