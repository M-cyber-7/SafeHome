import type { Device, Trust } from './types';
import { deviceName } from './formatters.ts';

export const ROW_HEIGHT = 64;
export type SortKey = 'name' | 'ip' | 'presence' | 'trust' | 'lastSeen';
export type DeviceFilter = { query: string; presence: 'all' | 'online' | 'offline'; trust: 'all' | Trust };
export function selectDevices(devices: readonly Device[], filter: DeviceFilter, sort: SortKey, descending: boolean): Device[] {
  const query = filter.query.trim().toLowerCase();
  const result = devices.filter(d =>
    (filter.presence === 'all' || d.online === (filter.presence === 'online')) &&
    (filter.trust === 'all' || d.trust === filter.trust) &&
    (!query || [d.mac, d.label, d.hostname, d.vendor, d.last_ip, d.device_type_hint].some(v => v?.toLowerCase().includes(query))));
  const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });
  const value = (d: Device): string => {
    switch (sort) {
      case 'name': return deviceName(d);
      case 'ip': return d.last_ip ?? '';
      case 'presence': return d.online ? '0' : '1';
      case 'trust': return d.trust;
      case 'lastSeen': return d.last_seen;
    }
  };
  return result.sort((a,b) => (descending ? -1 : 1) * collator.compare(value(a),value(b)) || a.mac.localeCompare(b.mac));
}

export function virtualRange(count: number, scrollTop: number, viewportHeight: number, rowHeight = ROW_HEIGHT, overscan = 5) {
  const total = Math.max(0, Math.floor(count));
  const height = Math.max(1, rowHeight);
  const viewport = Math.max(0, viewportHeight);
  const scroll = Math.min(Math.max(0, scrollTop), Math.max(0, total * height - viewport));
  const start = Math.max(0, Math.floor(scroll / height) - overscan);
  const end = Math.min(total, Math.ceil((scroll + viewport) / height) + overscan);
  return { start, end, top: start * height, bottom: (total - end) * height };
}

export function changedKeys<T>(previous: readonly T[], next: readonly T[], key: (item: T) => string | number) {
  const before = new Set(previous.map(key));
  const after = new Set(next.map(key));
  return { added: new Set(next.map(key).filter(k => !before.has(k))), removed: previous.filter(item => !after.has(key(item))) };
}
