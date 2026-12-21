export type Trust = 'unknown' | 'trusted' | 'ignored' | 'blocked_watch';
export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type Connection = 'disconnected' | 'connecting' | 'live' | 'stale';
export interface Gateway { ip: string | null; mac: string | null; status: string }
export interface Status {
  version: string; last_scan_at: string | null; last_port_scan_at: string | null;
  scan_in_progress: boolean; baseline_complete: boolean; devices_total: number;
  devices_online: number; alerts_unacked: number; gateway: Gateway;
}
export interface OpenPort { port: number; proto: string; service_hint: string | null; severity: Severity }
export interface Device {
  mac: string; vendor: string | null; hostname: string | null; label: string | null;
  trust: Trust; is_randomized_mac: boolean; device_type_hint: string | null;
  first_seen: string; last_seen: string; last_ip: string | null; online: boolean; open_ports: OpenPort[];
}
export interface Alert {
  id: number; created_at: string; severity: Severity; type: string; device_mac: string | null;
  title: string; message: string; acknowledged: boolean;
}
export interface Port extends OpenPort {
  device_mac: string; state: 'open' | 'closed'; banner: string | null;
  first_seen: string; last_seen: string;
}
export interface IpHistory { ip: string; first_seen: string; last_seen: string }
export interface DeviceDetail extends Device { ports: Port[]; ip_history: IpHistory[]; recent_alerts: Alert[] }
export interface Snapshot {
  connection: Connection; daemon_url: string; status: Status | null;
  devices: Device[]; alerts: Alert[]; last_updated_ms: number | null; message: string;
}
