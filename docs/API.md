# netguard-lan HTTP API v1

- `GET /healthz`, `GET /` (dashboard).
- `GET /api/status` → `{version, last_scan_at, last_port_scan_at, scan_in_progress, baseline_complete, devices_total, devices_online, alerts_unacked, gateway:{ip, mac, status:"ok"|"suspect"|"unknown"}}`
- `GET /api/devices?online=&trust=&q=&limit=&cursor=` → `{items:[Device], next_cursor}`
- `GET /api/devices/{mac}` → `Device` + `ports`, `ip_history`, `recent_alerts`
- `Device` = `{mac, vendor, hostname, label, trust, is_randomized_mac, device_type_hint, first_seen, last_seen, last_ip, online, open_ports:[{port, proto, service_hint, severity}]}`
- `GET /api/alerts?since=&severity=&acknowledged=&limit=&cursor=` → `{items:[Alert], next_cursor}`; `Alert` = `{id, created_at, severity, type, device_mac|null, title, message, acknowledged}`
- `GET /api/ports?open=&limit=&cursor=`
- `POST /api/devices/{mac}/trust` body `{trust}`; `POST /api/alerts/{id}/ack`
- `GET /api/events` (SSE): events `scan_started`, `scan_finished`, `device_online`, `device_offline`, `new_device`, `alert_created`, `gateway_status`; each with monotonic integer `id:` and JSON `data:`; heartbeat comment every 15 s.
- Hard caps: `limit` ≤ 200, request body ≤ 8 KB.

## Transport and access

The daemon binds to 127.0.0.1:8080 by default. The two public resources are the offline
HTML shell and a JSON health response `{"status":"ok"}`. Startup requires an ASCII bearer
token of at least 32 characters. Every `/api` request, including the stream, requires
`Authorization: Bearer <token>`. Compare credentials in constant time. After five failed
credential attempts from a socket peer in a 60-second window, credential attempts from that
peer receive 429 and `Retry-After` until the window ends. Forwarded peer headers are ignored.
Mutations check the request Origin and Sec-Fetch-Site against the server origin. Native
clients omit browser-only headers.
Reject a conflicting origin or a cross-site request even with a valid token.

Send JSON in UTF-8. Timestamps are ISO-8601 UTC strings. MAC addresses are six lowercase
colon-separated octets. IP addresses are IPv4 strings. Use JSON booleans for flags,
integers for counts, port numbers and IDs, and null for unknown timestamps, gateway
addresses, optional text and absent device associations. Protocols are `tcp` or `udp`.
Trust values are `unknown`, `trusted`, `ignored`, `blocked_watch`. Severity is one of
`info`, `low`, `medium`, `high`, `critical`. Alert types use the uppercase AlertType names.
Display all received text as plain text, including names, labels, banners and messages.

## Queries and mutations

Lists default to 50 records in descending ID order. Supply the last page's positive integer
`next_cursor` as `cursor` with the same filters. The cursor is exclusive and null ends a
list. Reject limits outside 1–200. Omitted filters accept all values. Boolean query values
are `true` and `false`. Match trust and severity exactly. Match `q` as a case-insensitive
substring of MAC, last IP, hostname, label or vendor. `since` is an inclusive UTC timestamp.

- The ports list returns `{items:[Port], next_cursor}`. A Port has
  `{device_mac, port, proto, state, service_hint, severity, banner, first_seen, last_seen}`.
  State is `open` or `closed`. The open filter selects the matching state.
- Device detail extends Device with `ports:[Port]`, `ip_history:[{ip, first_seen, last_seen}]`
  and `recent_alerts:[Alert]`. Return at most 200 per nested list, newest first.
- Trust changes accept a single JSON trust field. Acknowledgement takes no body.
  Successful mutations return 204 with no body and produce an audit record.
- GET success returns 200. Errors return JSON `{"detail":"..."}` without credentials or
  request echoes. Use 401 for authentication, 403 for origin, 404 for unknown resources,
  413 for bodies exceeding 8192 bytes, 422 for invalid parameters and 429 for client limits.

## Event stream

Use `text/event-stream` with an `event:` name, `id:`, one JSON `data:` line and a blank line.
The heartbeat is a comment and consumes no ID. Device events carry Device, alert creation
carries Alert, and gateway changes carry the gateway object from status. Scan events carry
`{kind, started_at}` and on completion also `{finished_at, hosts_found, duration_ms, error}`.
Kind is `arp` or `ports`. Replay buffered events strictly after `Last-Event-ID`.
Keep a bounded replay buffer and per-client queues, dropping the oldest queued item
on overflow. Clients refresh snapshots on connect, reconnect and gaps in event IDs.
