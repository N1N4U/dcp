<script>
  import { onMount } from "svelte";

  const FLOWS = [
    {
      id: "local",
      label: "Local / LAN",
      badge: "no account",
      steps: ["AI Client (same PC / LAN)", "http://127.0.0.1:{port}/mcp", "DCP daemon"],
      note: "Zero external tunnel. Works offline and with local CLI clients.",
      dep: null,
    },
    {
      id: "cloudflare-quick",
      label: "trycloudflare",
      badge: "temp HTTPS",
      steps: ["Gemini / Claude / ChatGPT", "https://<random>.trycloudflare.com", "cloudflared", "127.0.0.1:{port}/mcp"],
      note: "Free instant HTTPS URL with no account. URL changes on every restart.",
      dep: "cloudflared",
    },
    {
      id: "ngrok",
      label: "ngrok",
      badge: "static optional",
      steps: ["Gemini / Claude / ChatGPT", "https://<domain>.ngrok-free.app", "ngrok agent", "127.0.0.1:{port}/mcp"],
      note: "Supports a free reserved static domain. Authtoken stored encrypted in vault.enc.",
      dep: "ngrok",
    },
    {
      id: "cloudflare-named",
      label: "cloudflared (perm)",
      badge: "permanent domain",
      steps: ["Gemini / Claude / ChatGPT", "https://pc.n1n4u.in/mcp", "cloudflared --token", "127.0.0.1:{port}/mcp"],
      note: "Permanent custom domain via Cloudflare Tunnel. Auto-reconnects every 5s after sleep/wake.",
      dep: "cloudflared",
    },
  ];

  let status = $state(null);
  let tunnelInfo = $state(null);
  let routes = $state({});
  let keys = $state([]);
  let audit = $state([]);
  let deps = $state([]);
  let newKey = $state("");
  let notice = $state("");

  let selectedMode = $state("local");
  let publicUrl = $state("");
  let cfToken = $state("");
  let ngrokDomain = $state("");
  let ngrokToken = $state("");

  let slug = $state("");
  let routePath = $state("");
  let readOnly = $state(false);
  let keyLabel = $state("client");
  let keyScope = $state("*");
  let keyTtl = $state("never");

  let activeFlow = $derived(FLOWS.find((f) => f.id === selectedMode) ?? FLOWS[0]);
  let depForActive = $derived(
    activeFlow.dep ? deps.find((d) => d.name === activeFlow.dep) : null
  );

  async function refresh() {
    const [s, t, r, k, a] = await Promise.all([
      fetch("/api/status").then((res) => res.json()),
      fetch("/api/tunnel").then((res) => res.json()),
      fetch("/api/routes").then((res) => res.json()),
      fetch("/api/keys").then((res) => res.json()),
      fetch("/api/audit").then((res) => res.json()),
    ]);
    status = s;
    tunnelInfo = t;
    routes = r;
    keys = k;
    audit = a;
    if (!notice) {
      selectedMode = t.mode;
      publicUrl = t.public_url ?? "";
      ngrokDomain = t.ngrok_domain ?? "";
    }
  }

  async function checkDeps() {
    deps = await fetch("/api/tunnel/check-deps", { method: "POST" }).then((r) => r.json());
  }

  async function saveTunnel(e) {
    e.preventDefault();
    notice = "Saving & restarting tunnel...";
    const res = await fetch("/api/tunnel/configure", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mode: selectedMode,
        public_url: publicUrl,
        ngrok_domain: ngrokDomain,
        cloudflare_tunnel_token: cfToken || undefined,
        ngrok_authtoken: ngrokToken || undefined,
        restart: true,
      }),
    }).then((r) => r.json());
    cfToken = "";
    ngrokToken = "";
    notice = res.ok ? `Switched tunnel to ${selectedMode}.` : `Error: ${res.error}`;
    await refresh();
    setTimeout(() => (notice = ""), 4000);
  }

  async function restartTunnel() {
    await fetch("/api/tunnel/restart", { method: "POST" });
    await refresh();
  }

  async function addRoute(e) {
    e.preventDefault();
    if (!slug.trim() || !routePath.trim()) return;
    await fetch("/api/routes", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ slug: slug.trim(), path: routePath.trim(), read_only: readOnly }),
    });
    slug = "";
    routePath = "";
    readOnly = false;
    await refresh();
  }

  async function removeRoute(target) {
    await fetch(`/api/routes/${encodeURIComponent(target)}`, { method: "DELETE" });
    await refresh();
  }

  async function createKey(e) {
    e.preventDefault();
    const res = await fetch("/api/keys", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ label: keyLabel.trim(), scope: keyScope.trim(), ttl: keyTtl }),
    }).then((r) => r.json());
    if (res.key) {
      newKey = res.key;
    }
    await refresh();
  }

  async function revokeKey(id) {
    await fetch(`/api/keys/${encodeURIComponent(id)}`, { method: "DELETE" });
    await refresh();
  }

  async function setMode(sensitive_mode) {
    await fetch("/api/config", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sensitive_mode }),
    });
    await refresh();
  }

  function copy(text) {
    navigator.clipboard?.writeText(text);
  }

  onMount(() => {
    refresh();
    checkDeps();
    const es = new EventSource("/api/events");
    es.onmessage = () => refresh();
    return () => es.close();
  });
</script>

<main>
  <header>
    <div>
      <h1>DCP</h1>
      <div class="muted">Device Control Protocol · powered by MCP</div>
    </div>
    {#if status}
      <span class="pill {status.tunnel.connected ? 'ok' : 'warn'}">
        {status.tunnel.connected ? "Connected" : "Reconnecting"} · {status.tunnel.mode}
      </span>
    {/if}
  </header>

  {#if status}
    <div class="grid">
      <div class="card">
        <h2>Endpoints</h2>
        <div class="mono">MCP: :{status.mcp_port}/mcp</div>
        <div class="mono">UI : :{status.admin_port}</div>
        {#if status.tunnel.public_url}
          <div class="row" style="margin-top:8px">
            <span class="mono" style="word-break:break-all">{status.tunnel.public_url}</span>
            <button onclick={() => copy(status.tunnel.public_url)}>Copy</button>
          </div>
        {/if}
      </div>
      <div class="card">
        <h2>Security Mode</h2>
        <div class="row">
          <button
            class={status.sensitive_mode === "strict" ? "primary" : ""}
            onclick={() => setMode("strict")}
          >
            strict
          </button>
          <button
            class={status.sensitive_mode === "idc" ? "primary" : ""}
            onclick={() => setMode("idc")}
          >
            idc
          </button>
        </div>
        <div class="muted" style="margin-top:6px">
          auto-accept: {status.auto_accept ? "on" : "off"} · retry: {status.retry_interval_secs}s
        </div>
      </div>
      <div class="card">
        <h2>Health</h2>
        <div class="mono">sessions: {status.active_sessions}</div>
        <div class="mono">wakes: {status.tunnel.wake_events} · retries: {status.tunnel.reconnect_attempts}</div>
        <div class="row" style="margin-top:8px">
          <button onclick={restartTunnel}>Restart Tunnel</button>
          <button onclick={checkDeps}>Check CLI</button>
        </div>
      </div>
    </div>
  {/if}

  <section>
    <h2>Tunnel Mode &amp; Connection Flow</h2>
    <div class="tabs">
      {#each FLOWS as flow}
        <button
          type="button"
          class={selectedMode === flow.id ? "primary" : ""}
          onclick={() => (selectedMode = flow.id)}
        >
          {flow.label}
        </button>
      {/each}
    </div>

    <div class="flow-box">
      <div class="flow-steps">
        {#each activeFlow.steps as step, i}
          <span class="flow-node mono">{step.replace("{port}", String(status?.mcp_port ?? 55555))}</span>
          {#if i < activeFlow.steps.length - 1}
            <span class="muted">→</span>
          {/if}
        {/each}
      </div>
      <div class="muted" style="margin-top:8px">
        <span class="pill">{activeFlow.badge}</span>
        {activeFlow.note}
      </div>
      {#if depForActive}
        <div class="mono" style="margin-top:8px">
          <span class="pill {depForActive.installed ? 'ok' : 'warn'}">
            {depForActive.name}: {depForActive.installed ? "installed" : "missing"}
          </span>
          {#if !depForActive.installed}
            <span class="muted"> {depForActive.install_hint}</span>
          {/if}
        </div>
      {/if}
    </div>

    <form class="row" style="margin-top:12px" onsubmit={saveTunnel}>
      {#if selectedMode === "cloudflare-named"}
        <input
          placeholder="Permanent URL (e.g. https://pc.n1n4u.in)"
          bind:value={publicUrl}
        />
        <input
          type="password"
          placeholder={tunnelInfo?.has_cloudflare_token
            ? "Tunnel token saved (paste to replace)"
            : "Cloudflare tunnel token"}
          bind:value={cfToken}
        />
      {:else if selectedMode === "ngrok"}
        <input
          placeholder="Static domain (optional, e.g. my-box.ngrok-free.app)"
          bind:value={ngrokDomain}
        />
        <input
          type="password"
          placeholder={tunnelInfo?.has_ngrok_token
            ? "ngrok authtoken saved (paste to replace)"
            : "ngrok authtoken"}
          bind:value={ngrokToken}
        />
      {/if}
      <button class="primary" type="submit">Apply &amp; Restart Tunnel</button>
      {#if notice}
        <span class="muted">{notice}</span>
      {/if}
    </form>
  </section>

  <section>
    <h2>Repo Routes (/mcp/d/:slug)</h2>
    <form class="row" onsubmit={addRoute}>
      <input placeholder="slug (e.g. myapp)" bind:value={slug} />
      <input placeholder="folder path" bind:value={routePath} />
      <label class="muted"><input type="checkbox" bind:checked={readOnly} /> read-only</label>
      <button class="primary" type="submit">Add Route</button>
    </form>
    {#if Object.keys(routes).length}
      <table style="margin-top:10px">
        <thead><tr><th>Endpoint</th><th>Path</th><th></th></tr></thead>
        <tbody>
          {#each Object.entries(routes) as [name, cfg]}
            <tr>
              <td class="mono">/mcp/d/{name}</td>
              <td class="mono">{cfg.path}</td>
              <td><button class="danger" onclick={() => removeRoute(name)}>Remove</button></td>
            </tr>
          {/each}
        </tbody>
      </table>
    {/if}
  </section>

  <section>
    <h2>API Keys (Encrypted Vault · dcp- prefix)</h2>
    <form class="row" onsubmit={createKey}>
      <input placeholder="label" bind:value={keyLabel} />
      <input placeholder="scope (* or d/slug)" bind:value={keyScope} />
      <select bind:value={keyTtl}>
        <option value="never">never</option>
        <option value="10m">10m</option>
        <option value="24h">24h</option>
        <option value="30d">30d</option>
      </select>
      <button class="primary" type="submit">Create Key</button>
    </form>
    {#if newKey}
      <div class="card row" style="margin-top:10px;border-color:var(--ok)">
        <span class="mono" style="word-break:break-all">{newKey}</span>
        <button onclick={() => copy(newKey)}>Copy</button>
      </div>
    {/if}
    {#if keys.length}
      <table style="margin-top:10px">
        <thead><tr><th>Prefix</th><th>Label</th><th>Scope</th><th></th></tr></thead>
        <tbody>
          {#each keys as k}
            <tr>
              <td class="mono">{k.prefix}…</td>
              <td>{k.label}</td>
              <td class="mono">{k.scope}</td>
              <td><button class="danger" onclick={() => revokeKey(k.id)}>Revoke</button></td>
            </tr>
          {/each}
        </tbody>
      </table>
    {/if}
  </section>

  <section>
    <h2>Recent Audit Log</h2>
    {#if !audit.length}
      <div class="muted">No tool calls recorded yet.</div>
    {:else}
      <table>
        <thead><tr><th>Time</th><th>Route</th><th>Tool</th><th>OK</th></tr></thead>
        <tbody>
          {#each audit.slice(0, 20) as entry}
            <tr>
              <td class="mono muted">{entry.ts}</td>
              <td class="mono">{entry.route ?? "-"}</td>
              <td class="mono">{entry.tool ?? entry.event}</td>
              <td>{entry.ok ? "ok" : "err"}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    {/if}
  </section>
</main>
