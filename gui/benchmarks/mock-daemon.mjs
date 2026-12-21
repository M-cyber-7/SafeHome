// Test fixture only: loopback daemon for native performance sampling, no scans.
import { createServer } from 'node:http';
import { simulatedTransport } from '../src/lib/benchmark-fixture.ts';

const { transport } = simulatedTransport();
const token = 'netguard-local-benchmark';
const port = 18780;
const json = (res, status, value) => {
  res.writeHead(status, {'Content-Type':'application/json','Cache-Control':'no-store'});
  res.end(JSON.stringify(value));
};
function page(items, url) {
  const limit = Number(url.searchParams.get('limit') ?? '50');
  const cursor = Number(url.searchParams.get('cursor') ?? String(items.length+1));
  if (!Number.isInteger(limit) || limit<1 || limit>200 || !Number.isSafeInteger(cursor) || cursor<1) return null;
  const start = Math.max(0, items.length+1-cursor);
  const values=items.slice(start,start+limit);
  const remaining=items.length-start-values.length;
  return {items:values,next_cursor:remaining>0 ? remaining+1 : null};
}
const server = createServer(async (req,res) => {
  if(req.headers.authorization !== 'Bearer '+token) { json(res,401,{detail:'Benchmark credential required'}); return; }
  const url = new URL(req.url ?? '/', 'http://127.0.0.1:'+port);
  if(req.method !== 'GET') { json(res,405,{detail:'Read-only performance fixture'}); return; }
  if(url.pathname==='/api/events') {
    res.writeHead(200,{'Content-Type':'text/event-stream','Cache-Control':'no-store','Connection':'keep-alive'});
    res.write(': benchmark heartbeat\n\n');
    const timer=setInterval(()=>res.write(': benchmark heartbeat\n\n'),15000);
    res.on('close',()=>clearInterval(timer));
    return;
  }
  const data=await transport.state();
  if(url.pathname==='/api/status') { json(res,200,data.status); return; }
  if(url.pathname==='/api/devices' || url.pathname==='/api/alerts') {
    const values=page(url.pathname.endsWith('devices')?data.devices:data.alerts,url);
    json(res,values?200:422,values??{detail:'Invalid benchmark pagination'});
    return;
  }
  if(url.pathname.startsWith('/api/devices/')) {
    const mac=url.pathname.slice('/api/devices/'.length);
    try { json(res,200,await transport.detail(mac)); }
    catch { json(res,404,{detail:'Unknown fixture device'}); }
    return;
  }
  json(res,404,{detail:'Unknown fixture route'});
});
server.listen(port,'127.0.0.1',()=>console.log('Read-only benchmark daemon at http://127.0.0.1:'+port+' (500 simulated devices; token: '+token+')'));
process.on('SIGINT',()=>{ server.closeAllConnections(); server.close(); });
