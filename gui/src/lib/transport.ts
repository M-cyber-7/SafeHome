import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import type { Snapshot, DeviceDetail, Trust } from './types';

export interface AlertFocus { id: number; origin: string }
export type TokenStorage = 'saved' | 'sessionOnly';
export interface LocalSetup { canConnect: boolean; interfaces: string[]; showOnStart: boolean }

export interface DesktopTransport {
  subscribe: (onSnapshot: (snapshot: Snapshot) => void) => Promise<() => void>;
  subscribeAlertFocus?: (onFocus: (focus: AlertFocus) => void) => Promise<() => void>;
  state: () => Promise<Snapshot>;
  connect: (url: string, token: string | null) => Promise<TokenStorage>;
  connectLocal?: () => Promise<TokenStorage>;
  localSetup?: () => Promise<LocalSetup>;
  configureLocal?: (iface: string, subnet: string, authorized: boolean) => Promise<void>;
  disconnect: () => Promise<void>;
  forget: () => Promise<void>;
  detail: (mac: string) => Promise<DeviceDetail>;
  trust: (mac: string, trust: Trust) => Promise<void>;
  ack: (id: number) => Promise<void>;
}
export const nativeTransport: DesktopTransport = {
  subscribe: callback => listen<Snapshot>('netguard:snapshot', event => callback(event.payload)),
  subscribeAlertFocus: callback => listen<AlertFocus>("netguard:alert-focus", event => callback(event.payload)),
  state: () => invoke<Snapshot>('get_state'),
  connect: (daemonUrl, token) => invoke<TokenStorage>('connect', { daemonUrl, token }),
  connectLocal: () => invoke<TokenStorage>('connect_local'),
  localSetup: () => invoke<LocalSetup>('local_setup_options'),
  configureLocal: (iface, subnet, authorized) => invoke<void>('configure_local', { interface: iface, subnet, authorized }),
  disconnect: () => invoke<void>('disconnect'),
  forget: () => invoke<void>('forget_token'),
  detail: mac => invoke<DeviceDetail>('device_detail', { mac }),
  trust: (mac, trust) => invoke<void>('set_trust', { mac, trust }),
  ack: id => invoke<void>('ack_alert', { id })
};
