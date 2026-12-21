<script lang="ts">
  let { interfaces, busy, configure, skip }: {
    interfaces: string[];
    busy: boolean;
    configure: (iface: string, subnet: string, authorized: boolean) => Promise<void>;
    skip: () => void;
  } = $props();

  let iface = $state('');
  let subnet = $state('');
  let confirmed = $state(false);

  function submit(event: SubmitEvent) {
    event.preventDefault();
    if (!busy && confirmed && interfaces.includes(iface) && subnet.trim()) {
      const authorized = confirmed;
      confirmed = false;
      void configure(iface, subnet.trim(), authorized);
    }
  }
</script>

<div class="page-heading"><div><h1>Set up local monitoring</h1><p>Choose the network SafeHome may monitor.</p></div></div>
<section class="card settings-card">
  <form onsubmit={submit}>
    <label for="setup-interface">Network interface
      <select id="setup-interface" bind:value={iface} onchange={() => confirmed = false} required disabled={busy}>
        <option value="">Choose an interface</option>
        {#each interfaces as name (name)}<option value={name}>{name}</option>{/each}
      </select>
    </label>
    <label for="setup-subnet">IPv4 subnet (CIDR)
      <input id="setup-subnet" bind:value={subnet} oninput={() => confirmed = false}
        placeholder="192.168.1.0/24" maxlength="18" required disabled={busy}>
    </label>
    <label class="authorization"><input type="checkbox" bind:checked={confirmed} required disabled={busy}>
      I am authorized to monitor the selected network.
    </label>
    <div class="form-actions">
      <button class="primary" type="submit" disabled={busy || !confirmed || !iface || !subnet.trim()}>
        {busy ? 'Waiting for administrator…' : 'Authorize and start monitoring'}
      </button>
      <button type="button" onclick={skip} disabled={busy}>Connection settings</button>
    </div>
  </form>
</section>
