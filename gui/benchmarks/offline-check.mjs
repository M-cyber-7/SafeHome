// Dependency-free checks of the same model and fixture used by the Svelte UI.
// Node 24+ executes the project's TypeScript directly (type erasure).
import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { virtualRange, selectDevices, changedKeys } from '../src/lib/device-model.ts';
import { deviceName, formatTime, gatewayLabel, trustLabel } from '../src/lib/formatters.ts';
import { simulatedDevices, simulatedTransport } from '../src/lib/benchmark-fixture.ts';
const devices = simulatedDevices();
assert.equal(devices.length, 500);
assert.equal(new Set(devices.map(d=>d.mac)).size, 500);
assert.deepEqual(virtualRange(500,6400,384),{start:95,end:111,top:6080,bottom:24896});
assert.deepEqual(virtualRange(2,99999,384),{start:0,end:2,top:0,bottom:0});
let maxRows = 0;
const start = performance.now();
for(let scroll=0;scroll<=32000;scroll+=19) {
  const r=virtualRange(500,scroll,384);
  assert.equal(r.top+(r.end-r.start)*64+r.bottom,32000);
  assert.ok(r.start>=0 && r.end<=500);
  maxRows=Math.max(maxRows,r.end-r.start);
}
const elapsed=performance.now()-start;
assert.ok(maxRows<=17);
const filter={query:'demo-device',presence:'online',trust:'all'};
const online=selectDevices(devices,filter,'ip',false);
assert.equal(online.length,400);
assert.ok(online.every(d=>d.online));
assert.equal(devices[0].hostname,'demo-device-1');
assert.equal(deviceName({...devices[0],label:'<b>label</b>'}),'<b>label</b>');
assert.equal(formatTime(null),'Unknown');
assert.equal(gatewayLabel('unknown'),'Gateway not verified');
assert.equal(trustLabel('trusted'),'Trusted');
const fixture=simulatedTransport();
let updated;
const stop=await fixture.transport.subscribe(s=>{updated=s;});
const first=await fixture.transport.state();
fixture.churn();
assert.equal(updated.devices.length,500);
const delta=changedKeys(first.devices,updated.devices,d=>d.mac);
assert.equal(delta.added.size,1);
assert.equal(delta.removed.length,1);
await fixture.transport.ack(updated.alerts[0].id);
assert.equal(updated.alerts[0].acknowledged,true);
await fixture.transport.trust(updated.devices[0].mac,'trusted');
assert.equal((await fixture.transport.detail(updated.devices[0].mac)).trust,'trusted');
stop();
console.log('Offline model/fixture assertions passed.');
console.log('Virtualization: maximum '+maxRows+' rows at 384px viewport; 1,685 range checks in '+elapsed.toFixed(2)+' ms. Model only, not UI FPS.');
