import type { Device, Trust, Severity } from './types';
const dateFormat = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });
const numberFormat = new Intl.NumberFormat();
export function formatTime(value: string | number | null): string {
  if (value === null) return 'Unknown';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? 'Unknown' : dateFormat.format(date);
}
export function formatCount(count: number): string { return numberFormat.format(count); }
export function deviceName(device: Pick<Device, 'label' | 'hostname' | 'vendor' | 'mac'>): string {
  return device.label || device.hostname || device.vendor || device.mac;
}
export function trustLabel(trust: Trust): string {
  return { unknown: 'Unknown', trusted: 'Trusted', ignored: 'Ignored', blocked_watch: 'Blocked watch' }[trust];
}
export function severityLabel(severity: Severity): string {
  return { info: 'Info', low: 'Low', medium: 'Medium', high: 'High', critical: 'Critical' }[severity];
}
export function gatewayLabel(status: string): string {
  return status === 'ok' ? 'Gateway verified' : status === 'suspect' ? 'Gateway integrity warning' : 'Gateway not verified';
}
export function operationError(cause: unknown): string {
  return typeof cause === 'string' ? cause : 'Desktop operation failed';
}
