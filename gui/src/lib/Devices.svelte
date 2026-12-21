<script lang="ts">
  import { formatTime, deviceName, trustLabel } from './formatters';
  import { selectDevices, virtualRange, ROW_HEIGHT, type SortKey, type DeviceFilter } from './device-model';
  import type { Device, Snapshot } from './types';
  let { data, added, removed, openDevice }: {
    data: Snapshot;
    added: Set<string | number>;
    removed: Device[];
    openDevice: (mac: string) => void;
  } = $props();
  let query = $state('');
  let presence = $state<DeviceFilter['presence']>('all');
  let trust = $state<DeviceFilter['trust']>('all');
  let sort = $state<SortKey>('lastSeen');
  let descending = $state(true);
  let viewport = $state<HTMLDivElement>();
  let scrollTop = $state(0);
  let height = $state(420);
  const headings: { key: SortKey; label: string }[] = [
    {key:'name', label:'Device'}, {key:'ip', label:'IP address'}, {key:'presence', label:'Presence'}, {key:'trust', label:'Trust'}, {key:'lastSeen',label:'Last seen'}
  ];
  let liveKeys = $derived(new Set(data.devices.map(d => d.mac)));
  let leaving = $derived(new Set(removed.filter(d => !liveKeys.has(d.mac)).map(d => d.mac)));
  let selected = $derived(selectDevices([...data.devices, ...removed.filter(d => leaving.has(d.mac))], {query, presence, trust}, sort, descending));
  let range = $derived(virtualRange(selected.length, scrollTop, height));
  let rows = $derived(selected.slice(range.start, range.end));
  function resetScroll() { if (viewport) viewport.scrollTop = 0; scrollTop = 0; }
  function order(key: SortKey) {
    if (sort === key) descending = !descending;
    else { sort = key; descending = key === 'lastSeen'; }
    resetScroll();
  }
</script>
<div class="page-heading"><div><h1>Devices</h1><p>{data.devices.length.toLocaleString()} devices in snapshot</p></div></div>
<div class="card device-card">
  <div class="filters">
    <label class="search-label">Search devices<input type="search" placeholder="Name, MAC, IP or vendor" bind:value={query} oninput={resetScroll} maxlength="256"></label>
    <label>Presence<select bind:value={presence} onchange={resetScroll}><option value="all">All devices</option><option value="online">Online</option><option value="offline">Offline</option></select></label>
    <label>Trust<select bind:value={trust} onchange={resetScroll}><option value="all">Any trust</option><option value="unknown">Unknown</option><option value="trusted">Trusted</option><option value="ignored">Ignored</option><option value="blocked_watch">Blocked watch</option></select></label>
  </div>
  <p class="muted result-count" role="status">{selected.length - selected.filter(d => leaving.has(d.mac)).length} matching devices</p>
  <div class="device-table" role="table" aria-label="Devices" aria-rowcount={selected.length + 1}>
    <div class="device-head" role="row">
      {#each headings as heading (heading.key)}
        <div role="columnheader" aria-sort={sort === heading.key ? descending ? 'descending' : 'ascending' : 'none'}>
          <button class="sort" onclick={() => order(heading.key)}>{heading.label}{#if sort === heading.key}<span aria-hidden="true">{descending ? ' ↓' : ' ↑'}</span>{/if}</button>
        </div>
      {/each}
    </div>
    <div class="device-scroll" data-device-scroll role="rowgroup" bind:this={viewport} bind:clientHeight={height} onscroll={(event) => { scrollTop = event.currentTarget.scrollTop; }}>
      <div aria-hidden="true" style:height={range.top + 'px'}></div>
      {#each rows as device, i (device.mac)}
        <div class={['device-row', { arriving: added.has(device.mac), leaving: leaving.has(device.mac) }]} role="row" aria-rowindex={range.start + i + 2} style:height={ROW_HEIGHT + 'px'}>
          <div class="device-identity" role="cell"><span class={['device-dot', { 'online-dot': device.online }]}></span><button class="device-name" onclick={() => openDevice(device.mac)} disabled={leaving.has(device.mac)}><strong>{deviceName(device)}</strong><small>{device.mac}{device.is_randomized_mac ? ' · Randomized' : ''}</small></button></div>
          <div role="cell" class="mono truncate">{device.last_ip ?? 'Unknown'}</div>
          <div role="cell"><span class={['badge', { good: device.online }]}>{device.online ? 'Online' : 'Offline'}</span></div>
          <div role="cell"><span class={['badge', { good: device.trust === 'trusted', danger: device.trust === 'blocked_watch' }]}>{trustLabel(device.trust)}</span></div>
          <div role="cell" class="muted truncate">{formatTime(device.last_seen)}</div>
        </div>
      {/each}
      <div aria-hidden="true" style:height={range.bottom + 'px'}></div>
      {#if selected.length === 0}<p class="empty muted">{data.status ? 'No matching devices.' : 'No network snapshot available.'}</p>{/if}
    </div>
  </div>
</div>
