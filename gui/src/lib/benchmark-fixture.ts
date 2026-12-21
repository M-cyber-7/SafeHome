import type { DesktopTransport } from './transport';
import type { Alert, Device, DeviceDetail, Snapshot, Trust } from './types';

export function simulatedDevices(count = 500): Device[] {
  const stamp = '2026-12-21T00:00:00Z';
  return Array.from({length: count}, (_, i) => ({
    mac: '02:00:00:00:' + Math.floor(i/256).toString(16).padStart(2,'0') + ':' + (i%256).toString(16).padStart(2,'0'),
    hostname: 'demo-device-' + (i+1), vendor: 'Demo vendor', label: null,
    trust: i%4 === 0 ? 'trusted' : 'unknown', is_randomized_mac:true,
    device_type_hint: i%2 === 0 ? 'computer' : 'mobile', first_seen:stamp, last_seen:stamp,
    last_ip:'192.168.' + Math.floor(i/250) + '.' + (i%250+1), online:i%5 !== 0, open_ports:[]
  }));
}
export function simulatedTransport() {
  const devices = simulatedDevices();
  const alerts: Alert[] = [{
    id:1,created_at:'2026-12-21T00:00:00Z',severity:'high',type:'NEW_DEVICE',device_mac:devices[0].mac,
    title:'Simulated security alert',message:'Local benchmark fixture; no actual network event.',acknowledged:false
  }];
  let data: Snapshot = {
    daemon_url:'http://127.0.0.1:8080', connection:'live', message:'Connected to benchmark fixture',
    last_updated_ms:Date.now(), devices, alerts,
    status:{version:'benchmark',last_scan_at:'2026-12-21T00:00:00Z',last_port_scan_at:null,
      scan_in_progress:false,baseline_complete:true,devices_total:devices.length,
      devices_online:devices.filter(d=>d.online).length,alerts_unacked:1,gateway:{ip:'192.168.0.1',mac:null,status:'ok'}}
  };
  const listeners = new Set<(snapshot: Snapshot)=>void>();
  function push(changes: Partial<Snapshot>) {
    data = {...data, ...changes, last_updated_ms: Date.now()};
    for (const callback of listeners) callback(data);
  }
  const transport: DesktopTransport = {
    subscribe: async callback => { listeners.add(callback); return () => { listeners.delete(callback); }; },
    state: async () => data,
    connect: async () => { push({connection:'live',message:'Connected to benchmark fixture'}); return 'saved'; },
    disconnect: async () => { push({connection:'stale',message:'Disconnected'}); },
    forget: async () => { push({connection:'stale',message:'Disconnected'}); },
    detail: async mac => {
      const device = data.devices.find(d=>d.mac === mac);
      if (!device) throw new Error('Unknown simulated device');
      const detail: DeviceDetail = {...device,ports:[],ip_history:device.last_ip ? [{ip:device.last_ip,first_seen:device.first_seen,last_seen:device.last_seen}] : [],recent_alerts:data.alerts.filter(a=>a.device_mac === mac)};
      return detail;
    },
    trust: async (mac, trust: Trust) => { push({devices:data.devices.map(d=>d.mac === mac ? {...d,trust} : d)}); },
    ack: async id => {
      const next = data.alerts.map(a=>a.id === id ? {...a,acknowledged:true} : a);
      push({alerts:next,status:data.status ? {...data.status,alerts_unacked:next.filter(a=>!a.acknowledged).length} : null});
    }
  };
  let arrival = 0;
  function churn() {
    const next = data.devices.slice(1);
    const seed = next[next.length-1];
    const id = (++arrival).toString(16).padStart(8,'0');
    next.push({...seed,mac:'02:01:'+id.slice(0,2)+':'+id.slice(2,4)+':'+id.slice(4,6)+':'+id.slice(6,8),hostname:'new-simulated-device',online:true});
    const alert: Alert = {id:arrival+1,created_at:new Date().toISOString(),severity:'critical',type:'NEW_DEVICE',device_mac:next[next.length-1].mac,title:'Simulated device arrival',message:'Benchmark fixture event.',acknowledged:false};
    push({devices:next,alerts:[alert,...data.alerts].slice(0,200),
      status:data.status ? {...data.status,devices_total:next.length,devices_online:next.filter(d=>d.online).length,alerts_unacked:data.status.alerts_unacked+1} : null});
  }
  return {transport,churn};
}
