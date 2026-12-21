<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import type { DeviceDetail, Trust, Device } from './types';
  import type { DesktopTransport } from './transport';
  import { deviceName, formatTime, trustLabel, severityLabel, operationError } from './formatters';
  let { mac, summary, live, transport, onClose }: {
    mac: string;
    summary: Device | undefined;
    live: boolean;
    transport: DesktopTransport;
    onClose: () => void;
  } = $props();
  let dialog = $state<HTMLDialogElement>();
  let detail = $state.raw<DeviceDetail>();
  let trust = $state<Trust>(untrack(() => summary?.trust ?? 'unknown'));
  let error = $state('');
  let busy = $state(false);
  let disposed = false;
  let closing = $state(false);
  let closeTimer: ReturnType<typeof setTimeout> | undefined;
  let device = $derived(detail ?? summary);
  async function refresh() {
    if (!live || busy || disposed) return;
    busy = true; error = '';
    try {
      const value = await transport.detail(mac);
      if (!disposed) { detail = value; trust = value.trust; }
    } catch (cause) { if (!disposed) error = operationError(cause); }
    finally { if (!disposed) busy = false; }
  }
  async function applyTrust() {
    if (!live || busy || disposed) return;
    busy = true; error = '';
    try {
      await transport.trust(mac, trust);
      if (!disposed) { const value = await transport.detail(mac); if (!disposed) { detail = value; trust = value.trust; } }
    } catch (cause) { if (!disposed) error = operationError(cause); }
    finally { if (!disposed) busy = false; }
  }
  function close() {
    if (closing) return;
    closing = true;
    if (matchMedia('(prefers-reduced-motion: reduce)').matches) onClose();
    else closeTimer = setTimeout(onClose, 200);
  }
  onMount(() => {
    const modal = dialog;
    if (!modal) return;
    const previouslyFocused = document.activeElement;
    modal.showModal();
    void refresh();
    return () => {
      disposed = true;
      if (closeTimer !== undefined) clearTimeout(closeTimer);
      modal.close();
      if (previouslyFocused instanceof HTMLElement && previouslyFocused.isConnected) previouslyFocused.focus();
    };
  });
</script>
<dialog bind:this={dialog} class={['drawer', { closing }]} aria-labelledby="drawer-title" oncancel={(event) => { event.preventDefault(); close(); }}>
  <div class="drawer-header"><div><h2 id="drawer-title">{device ? deviceName(device) : 'Device details'}</h2><p class="mono muted">{mac}</p></div><button aria-label="Close device details" onclick={close}>✕</button></div>
  <div class="drawer-body">
    {#if !live}<p role="status" class="notice">Disconnected. Details may be stale; changes are disabled.</p>{/if}
    {#if error}<p role="alert" class="notice danger">{error}</p>{/if}
    {#if device}
      <div class="drawer-badges"><span class={['badge', { good: device.online }]}>{device.online ? 'Online' : 'Offline'}</span><span class="badge">{trustLabel(device.trust)}</span>{#if device.is_randomized_mac}<span class="badge">Randomized MAC</span>{/if}</div>
      <dl class="facts"><dt>IP address</dt><dd>{device.last_ip ?? 'Unknown'}</dd><dt>Vendor</dt><dd>{device.vendor ?? 'Unknown'}</dd><dt>Hostname</dt><dd>{device.hostname ?? 'Unknown'}</dd><dt>Device type</dt><dd>{device.device_type_hint ?? 'Unknown'}</dd><dt>First seen</dt><dd>{formatTime(device.first_seen)}</dd><dt>Last seen</dt><dd>{formatTime(device.last_seen)}</dd></dl>
    {/if}
    <section class="drawer-section"><h3>Trust</h3><div class="trust-controls"><label>Trust classification<select bind:value={trust} disabled={!live || busy || !detail}><option value="unknown">Unknown</option><option value="trusted">Trusted</option><option value="ignored">Ignored</option><option value="blocked_watch">Blocked watch</option></select></label><button class="primary" disabled={!live || busy || !detail || trust === detail.trust} onclick={applyTrust}>Save trust</button></div></section>
    <div class="section-heading"><h3>Device history</h3><button disabled={!live || busy} onclick={refresh}>{busy ? 'Loading…' : 'Refresh'}</button></div>
    {#if busy && !detail}<div class="skeleton" aria-label="Loading device history"></div>{/if}
    {#if detail}
      <section class="drawer-section"><h3>Ports</h3>{#each detail.ports as port (port.proto + ':' + port.port)}<div class="detail-row"><div><strong>{port.port}/{port.proto} · {port.state}</strong><small>{port.service_hint ?? 'Unknown service'}</small>{#if port.banner}<p class="wrap mono">{port.banner}</p>{/if}</div><span class={'severity ' + port.severity}>{severityLabel(port.severity)}</span></div>{:else}<p class="muted">No port history.</p>{/each}</section>
      <section class="drawer-section"><h3>IP history</h3>{#each detail.ip_history as ip (ip.ip + ip.first_seen)}<div class="detail-row"><strong class="mono">{ip.ip}</strong><small>{formatTime(ip.first_seen)} – {formatTime(ip.last_seen)}</small></div>{:else}<p class="muted">No IP history.</p>{/each}</section>
      <section class="drawer-section"><h3>Recent alerts</h3>{#each detail.recent_alerts as alert (alert.id)}<div class="detail-row"><div><strong>{alert.title}</strong><p>{alert.message}</p><small>{formatTime(alert.created_at)}</small></div><span class={'severity ' + alert.severity}>{severityLabel(alert.severity)}</span></div>{:else}<p class="muted">No recent alerts for this device.</p>{/each}</section>
    {:else if !busy}<p class="muted">Full device history is unavailable until a live detail request succeeds.</p>{/if}
  </div>
</dialog>
