<script lang="ts">
  import { tick } from "svelte";
  import type { Alert, Severity } from './types';
  import { formatTime, severityLabel, operationError } from './formatters';
  import type { DesktopTransport } from './transport';
  let { alerts, added, live, transport, openDevice, focusedId = null }: {
    alerts: Alert[];
    added: Set<string | number>;
    live: boolean;
    transport: DesktopTransport;
    openDevice: (mac: string) => void;
    focusedId?: number | null;
  } = $props();
  let focused = false;
  $effect(() => {
    if (!focused && focusedId !== null && alerts.some(alert => alert.id === focusedId)) {
      focused = true;
      void focusAlert(focusedId);
    }
  });
  async function focusAlert(id: number) {
    await tick();
    const target = document.getElementById(`alert-${id}`);
    target?.focus({preventScroll: true});
    target?.scrollIntoView({block: 'nearest'});
  }
  let severity = $state<'all' | Severity>('all');
  let unreadOnly = $state(false);
  let pending = $state.raw(new Set<number>());
  let error = $state('');
  let filtered = $derived(alerts.filter(a => (severity === 'all' || a.severity === severity) && (!unreadOnly || !a.acknowledged)));
  async function acknowledge(id: number) {
    if (!live || pending.has(id)) return;
    pending = new Set([...pending, id]);
    error = '';
    try { await transport.ack(id); }
    catch (cause) { error = operationError(cause); }
    finally { pending = new Set([...pending].filter(item => item !== id)); }
  }
</script>
<div class="page-heading"><div><h1>Alerts</h1><p>Recent security events from the daemon</p></div><span class="badge">{alerts.filter(a => !a.acknowledged).length} unacknowledged in feed</span></div>
<div class="card filters alert-filters"><label>Severity<select bind:value={severity}><option value="all">All severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option><option value="info">Info</option></select></label><label class="checkbox"><input type="checkbox" bind:checked={unreadOnly}> Unacknowledged only</label></div>
{#if error}<p class="notice danger" role="alert">{error}</p>{/if}
{#if focusedId !== null && !alerts.some(alert => alert.id === focusedId)}<p class="notice" role="status">Alert #{focusedId} is not yet available in the recent feed.</p>{/if}
<section class="alert-feed" aria-label="Recent alerts">
  {#each filtered as alert (alert.id)}
    <article id={`alert-${alert.id}`} tabindex="-1" class={['card alert-card', alert.severity, { 'alert-arriving': added.has(alert.id) }]}>
      <div class="alert-content"><div class="alert-meta"><span class={'severity ' + alert.severity}>{severityLabel(alert.severity)}</span><time>{formatTime(alert.created_at)}</time>{#if alert.acknowledged}<span class="badge good">Acknowledged</span>{/if}</div>
      <h2>{alert.title}</h2><p>{alert.message}</p>{#if alert.device_mac}<button class="link mono" onclick={() => { if (alert.device_mac) openDevice(alert.device_mac); }}>{alert.device_mac} →</button>{/if}</div>
      {#if !alert.acknowledged}<button disabled={!live || pending.has(alert.id)} onclick={() => acknowledge(alert.id)}>{pending.has(alert.id) ? 'Acknowledging…' : 'Acknowledge'}</button>{/if}
    </article>
  {:else}<div class="card empty"><h2>No matching alerts</h2><p>New security events will appear in this feed.</p></div>{/each}
</section>
