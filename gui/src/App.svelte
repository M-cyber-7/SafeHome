<script lang="ts">
  import { onMount } from 'svelte';
  import { snapshot, stale, live, changes, ingest, clearChanges } from './lib/stores';
  import { formatTime, operationError } from './lib/formatters';
  import { nativeTransport, type DesktopTransport, type AlertFocus, type LocalSetup, type TokenStorage } from './lib/transport';
  import Overview from './lib/Overview.svelte';
  import Devices from './lib/Devices.svelte';
  import Alerts from './lib/Alerts.svelte';
  import DeviceDrawer from './lib/DeviceDrawer.svelte';
  import FirstRun from './lib/FirstRun.svelte';
  import safeHomeIcon from '../src-tauri/icons/icon.png';
  let { transport = nativeTransport, benchmark = false }: {
    transport?: DesktopTransport;
    benchmark?: boolean;
  } = $props();
  type View = 'overview' | 'devices' | 'alerts' | 'settings' | 'setup';
  const navigation: { id: View; label: string; icon: string }[] = [
    {id:'overview',label:'Overview',icon:'◫'}, {id:'devices',label:'Devices',icon:'▤'},
    {id:'alerts',label:'Alerts',icon:'!'}, {id:'settings',label:'Settings',icon:'⚙'}
  ];
  let view = $state<View>('overview');
  let daemonUrl = $state('http://127.0.0.1:8080');
  let token = $state('');
  let tokenStorage = $state<TokenStorage | null>(null);
  let busy = $state(false);
  let error = $state('');
  let initialized = $state(false);
  let localSetup = $state<LocalSetup | null>(null);
  let setupComplete = $state(false);
  let alertFocus = $state.raw<AlertFocus | null>(null);
  let selected = $state.raw<{ mac: string; origin: string } | null>(null);
  function openDevice(mac: string) { selected = {mac, origin: $snapshot.daemon_url}; }
  $effect.pre(() => {
    if (alertFocus && alertFocus.origin !== $snapshot.daemon_url) alertFocus = null;
    if (selected && selected.origin !== $snapshot.daemon_url) selected = null;
  });
  let detailSummary = $derived(selected ? $snapshot.devices.find(d => d.mac === selected?.mac) : undefined);
  onMount(() => {
    let disposed = false;
    let unlisten: (() => void) | undefined;
    let unlistenFocus: (() => void) | undefined;
    let receivedEvent = false;
    async function initialize() {
      try {
        unlisten = await transport.subscribe(payload => {
          if (!disposed) { receivedEvent = true; ingest(payload); }
        });
        if (disposed) { unlisten(); return; }
        const initial = await transport.state();
        if (!disposed) {
          if (!receivedEvent) ingest(initial);
          daemonUrl = initial.daemon_url;
          initialized = true;
          unlistenFocus = await transport.subscribeAlertFocus?.(focus => {
            if (disposed || focus.origin !== $snapshot.daemon_url || !Number.isSafeInteger(focus.id) || focus.id <= 0) return;
            selected = null;
            alertFocus = focus;
            view = "alerts";
          });
          if (disposed) unlistenFocus?.();
          const options = await transport.localSetup?.().catch(() => null);
          if (!disposed && options) {
            localSetup = options;
            if (options.showOnStart && view === 'overview') view = 'setup';
          }
        }
      } catch { if (!disposed) error = 'Unable to initialize desktop connection'; }
    }
    void initialize();
    return () => { disposed = true; unlisten?.(); unlistenFocus?.(); clearChanges(); };
  });
  async function command(name: 'connect' | 'local' | 'disconnect' | 'forget') {
    if (busy || !initialized) return;
    busy = true; error = '';
    try {
      if (name === 'connect') {
        const pending = transport.connect(daemonUrl, token || null);
        token = '';
        tokenStorage = await pending;
      } else if (name === 'local') {
        if (!transport.connectLocal) return;
        token = '';
        tokenStorage = await transport.connectLocal();
        daemonUrl = 'http://127.0.0.1:8080';
      } else {
        token = '';
        if (name === 'disconnect') await transport.disconnect(); else await transport.forget();
        tokenStorage = null;
      }
    } catch (cause) { error = operationError(cause); }
    finally { busy = false; }
  }
  async function configureLocal(iface: string, subnet: string, authorized: boolean) {
    if (busy || !authorized || !transport.configureLocal) return;
    busy = true;
    error = '';
    try {
      await transport.configureLocal(iface, subnet, authorized);
      setupComplete = true;
      view = 'settings';
    } catch (cause) { error = operationError(cause); }
    finally { busy = false; }
  }
</script>

<div class="shell">
  <aside class="sidebar">
    <div class="brand"><img class="brand-icon" src={safeHomeIcon} alt="" width="36" height="36"/><div><strong>SafeHome</strong><small>LAN security</small></div></div>
    <nav aria-label="Main navigation">
      {#each navigation as item (item.id)}
        <button class={{ active: view === item.id }} aria-current={view === item.id ? 'page' : undefined} onclick={() => view = item.id}>
          <span class="nav-icon" aria-hidden="true">{item.icon}</span>{item.label}
          {#if item.id === 'alerts' && $snapshot.status && $snapshot.status.alerts_unacked > 0}<span class="nav-count">{$snapshot.status.alerts_unacked > 99 ? '99+' : $snapshot.status.alerts_unacked}</span>{/if}
        </button>
      {/each}
    </nav>
    <div class="sidebar-footer"><span class={['connection-dot', { connected: $live }]}></span><div><strong>{$live ? 'Daemon online' : 'Daemon offline'}</strong><small>{$snapshot.daemon_url}</small></div></div>
  </aside>
  <div class="workspace">
    <header class="topbar"><span class="topbar-title">Network monitor</span>{#if benchmark}<span class="badge">Simulated benchmark</span>{/if}<span class={['status-chip', { good: $live }]}><span class={['connection-dot', { connected: $live }]}></span>{$live ? 'Live' : $snapshot.connection === 'connecting' ? 'Connecting' : 'Disconnected'}</span><span class="last-sync">{$snapshot.last_updated_ms === null ? 'Not synced' : 'Synced ' + formatTime($snapshot.last_updated_ms)}</span></header>
    <main id="main-content">
      {#if error}<div class="notice danger" role="alert">{error}</div>{/if}
      {#if !$live && view !== 'setup'}<div class="notice disconnect-banner" role="status"><div><strong>{$snapshot.message}</strong><p>{#if $stale}Showing stale data from {formatTime($snapshot.last_updated_ms)}.{:else}No live data available.{/if} {#if $snapshot.message !== 'Disconnected'}The client retries automatically.{:else}Connect in Settings to resume.{/if}</p></div>{#if view !== 'settings'}<button onclick={() => view = 'settings'}>Connection settings</button>{/if}</div>{/if}
      {#key view}
        <div class="view-enter">
          {#if view === 'overview'}
            <Overview data={$snapshot} openAlerts={() => view = 'alerts'}/>
          {:else if view === 'devices'}
            <Devices data={$snapshot} added={$changes.newDevices} removed={$changes.removedDevices} {openDevice}/>
          {:else if view === 'alerts'}
            {#key $snapshot.daemon_url}{#key alertFocus}<Alerts alerts={$snapshot.alerts} added={$changes.newAlerts} live={$live} {transport} {openDevice} focusedId={alertFocus?.id ?? null}/>{/key}{/key}
          {:else if view === 'setup' && localSetup}
            <FirstRun interfaces={localSetup.interfaces} {busy} configure={configureLocal} skip={() => view = 'settings'}/>
          {:else}
            <div class="page-heading"><div><h1>Settings</h1><p>Connect to the SafeHome daemon</p></div></div>
            {#if localSetup?.canConnect}
              <section class="card settings-card"><h2>Local SafeHome</h2>
                {#if setupComplete}<p role="status">Local monitoring is enabled.</p>{/if}
                <div class="form-actions">
                  <button class="primary" onclick={() => command('local')} disabled={busy || !initialized}>Connect to local service</button>
                  {#if localSetup.interfaces.length && !setupComplete}<button onclick={() => view = 'setup'} disabled={busy}>Set up local monitoring</button>{/if}
                </div>
              </section>
            {/if}
            <section class="card settings-card"><h2>Daemon connection</h2>
              <form onsubmit={(event) => { event.preventDefault(); void command('connect'); }}>
                <label for="daemon">Daemon URL<input id="daemon" type="url" bind:value={daemonUrl} required maxlength="2048" disabled={busy}></label>
                <p class="muted">Use HTTPS or a loopback address. For a remote daemon, prefer a local SSH tunnel.</p>
                <label for="token">Bearer token<input id="token" type="password" bind:value={token} maxlength="4096" autocomplete="off" placeholder="Leave blank to reuse saved token" disabled={busy}></label>
                <p class="muted">SafeHome uses your operating system’s credential store to save tokens.</p>
                {#if tokenStorage === 'sessionOnly' && $snapshot.message !== 'Disconnected'}
                  <p class="notice" role="status">Windows couldn’t save this token. SafeHome will use it for this connection only. Enter it again when you reconnect manually.</p>
                {/if}
                <div class="form-actions"><button class="primary" type="submit" disabled={busy || !initialized}>{busy ? 'Working…' : 'Connect'}</button><button type="button" disabled={busy || !initialized} onclick={() => command('disconnect')}>Disconnect</button><button class="destructive" type="button" disabled={busy || !initialized} onclick={() => command('forget')}>Forget saved token</button></div>
              </form>
            </section>
            <section class="card"><h2>Connection status</h2><dl class="facts"><dt>Active daemon</dt><dd class="wrap">{$snapshot.daemon_url}</dd><dt>Status</dt><dd>{$snapshot.message}</dd><dt>Last successful snapshot</dt><dd>{formatTime($snapshot.last_updated_ms)}</dd></dl></section>
          {/if}
        </div>
      {/key}
    </main>
  </div>
</div>
{#if selected}
  {#key selected.origin + selected.mac}
    <DeviceDrawer mac={selected.mac} summary={detailSummary} live={$live} {transport} onClose={() => selected = null}/>
  {/key}
{/if}
