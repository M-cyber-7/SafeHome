<script lang="ts">
  import Counter from './Counter.svelte';
  import { formatTime, gatewayLabel, severityLabel } from './formatters';
  import type { Snapshot } from './types';
  let { data, openAlerts }: { data: Snapshot; openAlerts: () => void } = $props();
</script>
<div class="page-heading"><div><h1>Overview</h1><p>Network health and discovery status</p></div>
  {#if data.status}<span class={['badge', { good: data.status.scan_in_progress }]}>{data.status.scan_in_progress ? 'Scan running' : 'Scan idle'}</span>{/if}
</div>
{#if data.status}
  <section class="metrics" aria-label="Network counters">
    <div class="card metric"><span>Known devices</span><strong><Counter value={data.status.devices_total}/></strong></div>
    <div class="card metric"><span>Online now</span><strong><Counter value={data.status.devices_online}/></strong></div>
    <div class="card metric alert-metric"><span>Unacknowledged alerts</span><strong><Counter value={data.status.alerts_unacked}/></strong><button class="link" onclick={openAlerts}>View alerts →</button></div>
  </section>
  <div class="overview-grid">
    <section class="card gateway-card"><h2>Gateway integrity</h2>
      {#key data.status.gateway.status}
        <div class={['gateway', { good: data.status.gateway.status === 'ok', danger: data.status.gateway.status === 'suspect' }]}>
          <div class="shield"><span>{data.status.gateway.status === 'ok' ? '✓' : data.status.gateway.status === 'suspect' ? '!' : '?'}</span></div>
          <div><h3>{gatewayLabel(data.status.gateway.status)}</h3><p>{data.status.gateway.ip ?? 'Unknown IP'}</p><p class="mono muted">{data.status.gateway.mac ?? 'Unknown MAC'}</p></div>
        </div>
      {/key}
      <p class="muted">{data.status.baseline_complete ? 'Baseline established' : 'Baseline building'}</p>
    </section>
    <section class="card"><h2>Discovery</h2><dl class="facts"><dt>Last network scan</dt><dd>{formatTime(data.status.last_scan_at)}</dd><dt>Last port scan</dt><dd>{formatTime(data.status.last_port_scan_at)}</dd><dt>Daemon version</dt><dd>{data.status.version}</dd></dl></section>
  </div>
  <section class="card"><div class="section-heading"><h2>Recent alerts</h2><button class="link" onclick={openAlerts}>All alerts →</button></div>
    {#each data.alerts.slice(0, 3) as alert (alert.id)}
      <div class="recent-alert"><span class={'severity ' + alert.severity}>{severityLabel(alert.severity)}</span><div><strong>{alert.title}</strong><small>{formatTime(alert.created_at)}</small></div></div>
    {:else}<p class="muted">No recent alerts.</p>{/each}
  </section>
{:else if data.connection === 'connecting'}
  <div class="metrics" aria-label="Loading network overview">{#each [1,2,3] as item (item)}<div class="card skeleton"></div>{/each}</div>
{:else}<section class="card empty"><h2>No network snapshot</h2><p>Connect to your daemon in Settings to see current network health.</p></section>{/if}
