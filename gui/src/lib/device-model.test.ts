import { describe, expect, it } from 'vitest';
import { changedKeys, selectDevices, virtualRange } from './device-model';
import { gatewayLabel, severityLabel, formatCount } from './formatters';
import type { Device } from './types';

function device(mac: string, label: string, online: boolean, ip: string): Device {
  return {mac,label,online,last_ip:ip,trust:online?'trusted':'unknown',hostname:null,vendor:null,is_randomized_mac:false,device_type_hint:null,first_seen:'2026-01-01T00:00:00Z',last_seen:'2026-01-01T00:00:00Z',open_ports:[]};
}
describe('device virtualization', () => {
  it('bounds rendering at 500 devices and keeps total scroll height', () => {
    const r = virtualRange(500, 6400, 384);
    expect(r).toEqual({start:95,end:111,top:6080,bottom:24896});
    expect(r.top + (r.end-r.start)*64 + r.bottom).toBe(32000);
  });
  it('clamps scroll after filters shrink the result set', () => {
    expect(virtualRange(2, 99999, 384)).toEqual({start:0,end:2,top:0,bottom:0});
    expect(virtualRange(0, -1, 0)).toEqual({start:0,end:0,top:0,bottom:0});
    const end = virtualRange(500, 99999, 384);
    expect(end.end).toBe(500);
    expect(end.end-end.start).toBeLessThanOrEqual(16);
  });
  it('sorts naturally and filters without mutating the snapshot', () => {
    const devices = [device('b','Device 10',false,'192.168.1.10'),device('a','Device 2',true,'192.168.1.2')];
    const all = {query:'',presence:'all',trust:'all'} as const;
    expect(selectDevices(devices,all,'ip',false).map(d=>d.mac)).toEqual(['a','b']);
    expect(selectDevices(devices,{...all,query:'DEVICE',presence:'online'},'name',false).map(d=>d.mac)).toEqual(['a']);
    expect(devices.map(d=>d.mac)).toEqual(['b','a']);
    expect(selectDevices(devices,{...all,trust:'trusted'},'name',true)).toHaveLength(1);
  });
  it('detects only real additions and departures', () => {
    const result = changedKeys([{id:1},{id:2}], [{id:2},{id:3}], item=>item.id);
    expect([...result.added]).toEqual([3]);
    expect(result.removed).toEqual([{id:1}]);
  });
});
describe('display labels', () => {
  it('does not imply unknown gateway verification', () => {
    expect(gatewayLabel('ok')).toBe('Gateway verified');
    expect(gatewayLabel('unexpected')).toBe('Gateway not verified');
    expect(severityLabel('critical')).toBe('Critical');
    expect(formatCount(500)).toBe('500');
  });
});
