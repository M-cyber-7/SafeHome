import { describe, expect, it } from 'vitest';
import { get } from 'svelte/store';
import { createClientStore } from './stores';
import { deviceName, formatTime, trustLabel } from './formatters';
import type { Status } from './types';

describe('client store', () => {
  it('distinguishes absent data, live data and stale cache', () => {
    const { snapshot, stale, live } = createClientStore();
    expect(get(stale)).toBe(false);
    expect(get(live)).toBe(false);
    const status: Status = {
      version: '1', last_scan_at: null, last_port_scan_at: null, scan_in_progress: false,
      baseline_complete: true, devices_total: 2, devices_online: 1, alerts_unacked: 0,
      gateway: { ip: null, mac: null, status: 'unknown' }
    };
    snapshot.update(s => ({ ...s, status, connection: 'live' }));
    expect(get(live)).toBe(true);
    snapshot.update(s => ({ ...s, connection: 'stale' }));
    expect(get(stale)).toBe(true);
    expect(get(live)).toBe(false);
    expect(get(snapshot).status).toEqual(status);
  });
});
describe('formatters', () => {
  it('uses plain text and handles unknown times', () => {
    expect(deviceName({ label: '<b>device</b>', hostname: null, vendor: null, mac: '00:00:00:00:00:00' })).toBe('<b>device</b>');
    expect(formatTime(null)).toBe('Unknown');
    expect(formatTime('invalid')).toBe('Unknown');
    expect(trustLabel('blocked_watch')).toBe('Blocked watch');
  });
});

describe('snapshot changes', () => {
  it('does not animate the initial snapshot or a different daemon', () => {
    const { snapshot, changes, ingest, clearChanges } = createClientStore();
    const status: Status = {
      version: '1', last_scan_at: null, last_port_scan_at: null, scan_in_progress: false,
      baseline_complete: true, devices_total: 0, devices_online: 0, alerts_unacked: 0,
      gateway: { ip: null, mac: null, status: 'unknown' }
    };
    const first = { ...get(snapshot), status, connection: 'live' as const };
    const alert = { id: 1, created_at: '2026-01-01T00:00:00Z', severity: 'high' as const,
      type: 'NEW_DEVICE', device_mac: null, title: 'New', message: 'New', acknowledged: false };
    ingest({...first, alerts:[alert]});
    expect(get(changes).newAlerts.size).toBe(0);
    ingest({...first, alerts:[{...alert,id:2},alert]});
    expect([...get(changes).newAlerts]).toEqual([2]);
    ingest({...first, daemon_url:'https://another.example/',alerts:[{...alert,id:3}]});
    expect(get(changes).newAlerts.size).toBe(0);
    clearChanges();
  });
});
