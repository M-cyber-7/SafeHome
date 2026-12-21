import { mount, tick } from 'svelte';
import App from './App.svelte';
import { simulatedTransport } from './lib/benchmark-fixture';
import './theme.css';
import './benchmark.css';

const target = document.getElementById('app');
const output = document.getElementById('results');
const run = document.querySelector<HTMLButtonElement>('#run-scroll');
const churn = document.querySelector<HTMLButtonElement>('#churn');
if (!target || !output || !run || !churn) throw new Error('Missing benchmark controls');
const fixture = simulatedTransport();
const initialStart = performance.now();
mount(App,{target,props:{transport:fixture.transport,benchmark:true}});
const ready = await fixture.transport.state();
await tick();
await new Promise<void>(resolve=>requestAnimationFrame(()=>requestAnimationFrame(()=>resolve())));
const rendererMs = performance.now()-initialStart;
output.textContent = 'Fixture ready: '+ready.devices.length+' devices; renderer mount-to-paint '+rendererMs.toFixed(1)+' ms (not native cold start).';
churn.onclick = () => fixture.churn();
run.onclick = async () => {
  run.disabled = true;
  try {
    const button = [...target.querySelectorAll<HTMLButtonElement>('nav button')].find(b=>b.textContent?.includes('Devices'));
    button?.click();
    await tick();
    await new Promise<void>(resolve=>requestAnimationFrame(()=>requestAnimationFrame(()=>resolve())));
    const viewport = target.querySelector<HTMLDivElement>('[data-device-scroll]');
    if (!viewport || viewport.scrollHeight <= viewport.clientHeight) throw new Error('No scrollable device viewport');
    const samples: number[] = [];
    let maxRows = 0;
    let previous = performance.now();
    const start = previous;
    const span = viewport.scrollHeight - viewport.clientHeight;
    await new Promise<void>(resolve => {
      function frame(now: number) {
        samples.push(now-previous); previous=now;
        const fraction=Math.min(1,(now-start)/5000);
        viewport!.scrollTop=Math.round(span*fraction);
        maxRows=Math.max(maxRows,viewport!.querySelectorAll('[role="row"]').length);
        if (fraction < 1) requestAnimationFrame(frame); else resolve();
      }
      requestAnimationFrame(frame);
    });
    const elapsed = samples.reduce((a,b)=>a+b,0);
    const sorted = [...samples].sort((a,b)=>a-b);
    const p95=sorted[Math.min(sorted.length-1,Math.floor(sorted.length*.95))];
    output.textContent='500-device scroll: '+(samples.length*1000/elapsed).toFixed(1)+' FPS; p95 frame '+p95.toFixed(1)+' ms; max rendered rows '+maxRows+'. Renderer only; native CPU/RAM/startup not measured.';
  } catch {
    output.textContent='Benchmark could not run. Keep the tab visible and try again.';
  } finally { run.disabled=false; }
};
