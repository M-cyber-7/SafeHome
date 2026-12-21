import { writable, derived, get } from 'svelte/store';
import { changedKeys } from './device-model';
import type { Snapshot, Device } from './types';

export function createClientStore() {
  const snapshot = writable<Snapshot>({
    connection: 'disconnected', daemon_url: 'http://127.0.0.1:8080',
    status: null, devices: [], alerts: [], last_updated_ms: null, message: 'Disconnected'
  });
  const stale = derived(snapshot, s => s.connection !== 'live' && s.status !== null);
  const live = derived(snapshot, s => s.connection === 'live');
  const changes = writable({ newDevices: new Set<string | number>(), removedDevices: [] as Device[], newAlerts: new Set<string | number>() });
  let timer: ReturnType<typeof setTimeout> | undefined;
  function clearChanges() {
    if (timer !== undefined) clearTimeout(timer);
    timer = undefined;
    changes.set({ newDevices: new Set(), removedDevices: [], newAlerts: new Set() });
  }
  function ingest(next: Snapshot) {
    const previous = get(snapshot);
    if (previous.daemon_url !== next.daemon_url || next.status === null) clearChanges();
    else if (previous.status !== null && previous.connection === 'live' && next.connection === 'live') {
      const devices = changedKeys(previous.devices, next.devices, d => d.mac);
      const alerts = changedKeys(previous.alerts, next.alerts, a => a.id);
      if (devices.added.size || devices.removed.length || alerts.added.size) {
        clearChanges();
        changes.set({ newDevices: devices.added, removedDevices: devices.removed, newAlerts: alerts.added });
        timer = setTimeout(clearChanges, 280);
      }
    }
    snapshot.set(next);
  }
  return { snapshot, stale, live, changes, ingest, clearChanges };
}
export const { snapshot, stale, live, changes, ingest, clearChanges } = createClientStore();
