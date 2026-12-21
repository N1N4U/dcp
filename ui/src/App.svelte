<script>
  import { onMount } from "svelte";

  const NAV_OPS = [
    { id: "overview", label: "Overview" },
    { id: "tunnels", label: "Tunnels" },
    { id: "routes", label: "Routes" },
    { id: "keys", label: "API Keys" },
    { id: "audit", label: "Audit Log" },
  ];

  const NAV_MGMT = [{ id: "settings", label: "Settings" }];

  const FLOWS = [
    {
      id: "local",
      label: "Local / LAN",
      badge: "no account",
      steps: ["AI Client (local)", "http://127.0.0.1:{port}/mcp", "dcp daemon"],
      note: "Zero external tunnel. Works offline and with local CLI clients.",
      dep: null,
    },
    {
      id: "cloudflare-quick",
      label: "trycloudflare",
      badge: "temp HTTPS",
      steps: ["AI Client", "https://<random>.trycloudflare.com", "cloudflared", "127.0.0.1:{port}/mcp"],
      note: "Instant free HTTPS URL without an account. URL rotates on restart.",
      dep: "cloudflared",
    },
    {
      id: "ngrok",
      label: "ngrok",
      badge: "static optional",
      steps: ["AI Client", "https://<domain>.ngrok-free.app", "ngrok", "127.0.0.1:{port}/mcp"],
      note: "Optional reserved static domain. Authtoken stored encrypted in vault.enc.",
      dep: "ngrok",
    },
    {
      id: "cloudflare-named",
      label: "cloudflared",
      badge: "permanent",
      steps: ["AI Client", "https://pc.n1n4u.in/mcp", "cloudflared --token", "127.0.0.1:{port}/mcp"],
      note: "Permanent custom domain via Cloudflare Tunnel. Reconnects every 5s after sleep/wake.",
      dep: "cloudflared",
    },
  ];

  let activeTab = $state("overview");
  let sidebarCollapsed = $state(false);

  let status = $state(null);
  let tunnelInfo = $state(null);
  let routes = $state({});
  let keys = $state([]);
  let audit = $state([]);
  let deps = $state([]);
  let newKey = $state("");
  let notice = $state("");
  let copied = $state("");

  let selectedMode = $state("local");
  let publicUrl = $state("");
  let cfToken = $state("");
  let ngrokDomain = $state("");
  let ngrokToken = $state("");

  let slug = $state("");
  let routePath = $state("");
  let readOnly = $state(false);

  let keyLabel = $state("gemini");
  let keyScope = $state("*");
  let keyTtl = $state("never");

  let activeFlow = $derived(FLOWS.find((f) => f.id === selectedMode) ?? FLOWS[0]);
  let depForActive = $derived(
    activeFlow.dep ? deps.find((d) => d.name === activeFlow.dep) : null
  );
  let currentGroup = $derived(activeTab === "settings" ? "Management" : "Operations");
  let currentLabel = $derived(
    [...NAV_OPS, ...NAV_MGMT].find((n) => n.id === activeTab)?.label ?? "Overview"
  );

  function fmtUptime(secs) {
    if (!secs && secs !== 0) return "—";
    if (secs < 60) return `${secs}s`;
    if (secs < 3600) return `${Math.floor(secs / 60)}m`;
    const h = Math.floor(secs / 3600);
    const m = Math.floor((secs % 3600) / 60);
    return `${h}h ${m}m`;
  }

  async function refresh() {
    try {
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
    } catch {
      // ignore transient reconnect errors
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
    notice = res.ok ? `Tunnel switched to ${selectedMode}.` : `Error: ${res.error}`;
    await refresh();
    setTimeout(() => (notice = ""), 3500);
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
    if (res.key) newKey = res.key;
    await refresh();
  }

  async function revokeKey(id) {
    await fetch(`/api/keys/${encodeURIComponent(id)}`, { method: "DELETE" });
    await refresh();
  }

  async function updateConfig(patch) {
    await fetch("/api/config", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(patch),
    });
    await refresh();
  }

  function copy(text, tag) {
    navigator.clipboard?.writeText(text);
    copied = tag;
    setTimeout(() => (copied = ""), 1500);
  }

  onMount(() => {
    refresh();
    checkDeps();
    const es = new EventSource("/api/events");
    es.onmessage = () => refresh();
    const iv = setInterval(refresh, 10000);
    return () => {
      es.close();
      clearInterval(iv);
    };
  });
</script>

<div class="shell">
  <div class="workspace">
    <!-- Sidebar (Hex + VS Code inspired) -->
    <aside class="sidebar {sidebarCollapsed ? 'collapsed' : ''}">
      <div class="brand">
        <div class="brand-left">
          <div class="brand-mark">◆</div>
          {#if !sidebarCollapsed}
            <div class="brand-text">
              <span class="brand-name">DCP</span>
              <span class="brand-sub">Device Control Protocol</span>
            </div>
          {/if}
        </div>
        <button
          class="icon-btn"
          title="Toggle sidebar"
          onclick={() => (sidebarCollapsed = !sidebarCollapsed)}
        >
          <svg class="ic" viewBox="0 0 24 24">
            <rect x="3" y="3" width="18" height="18" rx="2" />
            <line x1="9" y1="3" x2="9" y2="21" />
          </svg>
        </button>
      </div>

      <nav class="nav">
        <div class="nav-group">
          {#if !sidebarCollapsed}<div class="nav-label">Operations</div>{/if}
          {#each NAV_OPS as item}
            <button
              class="nav-item {activeTab === item.id ? 'active' : ''}"
              title={item.label}
              onclick={() => (activeTab = item.id)}
            >
              {#if item.id === "overview"}
                <svg class="ic" viewBox="0 0 24 24"><path d="M3 10.5L12 3l9 7.5V20a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z" /></svg>
              {:else if item.id === "tunnels"}
                <svg class="ic" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9" /><path d="M3.6 9h16.8M3.6 15h16.8M12 3a15 15 0 0 1 0 18M12 3a15 15 0 0 0 0 18" /></svg>
              {:else if item.id === "routes"}
                <svg class="ic" viewBox="0 0 24 24"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z" /></svg>
              {:else if item.id === "keys"}
                <svg class="ic" viewBox="0 0 24 24"><circle cx="8" cy="15" r="4" /><path d="M10.8 12.2L20 3M17 6l3 3" /></svg>
              {:else}
                <svg class="ic" viewBox="0 0 24 24"><polyline points="4 17 10 11 4 5" /><line x1="12" y1="19" x2="20" y2="19" /></svg>
              {/if}
              {#if !sidebarCollapsed}
                <span>{item.label}</span>
                {#if activeTab === item.id}<span class="nav-dot"></span>{/if}
              {/if}
            </button>
          {/each}
        </div>

        <div class="nav-group">
          {#if !sidebarCollapsed}<div class="nav-label">Management</div>{/if}
          {#each NAV_MGMT as item}
            <button
              class="nav-item {activeTab === item.id ? 'active' : ''}"
              title={item.label}
              onclick={() => (activeTab = item.id)}
            >
              <svg class="ic" viewBox="0 0 24 24"><circle cx="12" cy="12" r="3" /><path d="M19.4 15a1.6 1.6 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.6 1.6 0 0 0-1.8-.3 1.6 1.6 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.6 1.6 0 0 0-1-1.5 1.6 1.6 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.6 1.6 0 0 0 .3-1.8 1.6 1.6 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.6 1.6 0 0 0 1.5-1 1.6 1.6 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.6 1.6 0 0 0 1.8.3h.1a1.6 1.6 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.6 1.6 0 0 0 1 1.5 1.6 1.6 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.6 1.6 0 0 0-.3 1.8v.1a1.6 1.6 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.6 1.6 0 0 0-1.5 1z" /></svg>
              {#if !sidebarCollapsed}
                <span>{item.label}</span>
                {#if activeTab === item.id}<span class="nav-dot"></span>{/if}
              {/if}
            </button>
          {/each}
        </div>
      </nav>

      <div class="sidebar-foot">
        <div class="brand-left">
          <div class="avatar">DC</div>
          {#if !sidebarCollapsed}
            <div class="brand-text">
              <span class="brand-name">{status ? `v${status.version}` : "—"}</span>
              <span class="brand-sub">{status ? `${status.sensitive_mode} mode` : "connecting"}</span>
            </div>
          {/if}
        </div>
      </div>
    </aside>

    <!-- Main column -->
    <div class="main-col">
      <header class="topbar">
        <div class="breadcrumb">
          <span class="group">{currentGroup}</span>
          <span class="sep">›</span>
          <span class="page">{currentLabel}</span>
        </div>
        {#if status}
          <span class="badge {status.tunnel.connected ? 'ok' : 'warn'}">
            <span class="dot"></span>
            {status.tunnel.connected ? "Connected" : "Reconnecting"} · {status.tunnel.mode}
          </span>
        {:else}
          <span class="badge warn"><span class="dot"></span>Offline</span>
        {/if}
      </header>

      <div class="content">
        <div class="page-inner">
          {#if activeTab === "overview"}
            <div class="page-head">
              <div>
                <h1 class="page-title">Device Control Protocol</h1>
                <p class="page-desc">Always-on MCP daemon telemetry, tunnel connectivity, and quick actions.</p>
              </div>
              <div class="seg">
                <button
                  class={status?.sensitive_mode === "strict" ? "active" : ""}
                  onclick={() => updateConfig({ sensitive_mode: "strict" })}
                >strict</button>
                <button
                  class={status?.sensitive_mode === "idc" ? "active" : ""}
                  onclick={() => updateConfig({ sensitive_mode: "idc" })}
                >idc</button>
              </div>
            </div>

            <div class="kpi-grid">
              <div class="kpi">
                <div class="kpi-top"><span>MCP Endpoint</span></div>
                <div class="kpi-val mono">:{status?.mcp_port ?? 55555}</div>
                <div class="kpi-sub mono">{status?.tunnel.public_url ?? "http://127.0.0.1:55555/mcp"}</div>
              </div>
              <div class="kpi">
                <div class="kpi-top"><span>Active Sessions</span></div>
                <div class="kpi-val">{status?.active_sessions ?? 0}</div>
                <div class="kpi-sub">API keys: {keys.length} · Routes: {Object.keys(routes).length}</div>
              </div>
              <div class="kpi">
                <div class="kpi-top"><span>Daemon Uptime</span></div>
                <div class="kpi-val">{fmtUptime(status?.uptime_secs)}</div>
                <div class="kpi-sub">Wakes: {status?.tunnel.wake_events ?? 0} · Retries: {status?.tunnel.reconnect_attempts ?? 0}</div>
              </div>
            </div>

            <div class="panel">
              <div class="panel-head">
                <div>
                  <h2 class="panel-title">
                    Quick Operations
                    <span class="badge ok">24x7 Auto-Retry {status?.retry_interval_secs ?? 5}s</span>
                  </h2>
                  <p class="panel-desc">Manage tunnel recovery, copy MCP URLs, or jump straight to key/route setup.</p>
                </div>
              </div>
              <div class="action-grid">
                <div class="action-card">
                  <div>
                    <div class="action-title">Copy MCP URL</div>
                    <div class="action-sub">Global endpoint for Gemini, Claude, or CLI.</div>
                  </div>
                  <button
                    class="btn"
                    onclick={() => copy(status?.tunnel.public_url ?? `http://127.0.0.1:${status?.mcp_port ?? 55555}/mcp`, "mcp")}
                  >{copied === "mcp" ? "Copied" : "Copy URL"}</button>
                </div>
                <div class="action-card">
                  <div>
                    <div class="action-title">Restart Tunnel</div>
                    <div class="action-sub">Force immediate reconnect of the active tunnel.</div>
                  </div>
                  <button class="btn" onclick={restartTunnel}>Restart</button>
                </div>
                <div class="action-card">
                  <div>
                    <div class="action-title">Repo Routes</div>
                    <div class="action-sub">Jail AI clients to /mcp/d/:slug directories.</div>
                  </div>
                  <button class="btn" onclick={() => (activeTab = "routes")}>Manage</button>
                </div>
                <div class="action-card">
                  <div>
                    <div class="action-title">Create API Key</div>
                    <div class="action-sub">Generate encrypted dcp- key (permanent or TTL).</div>
                  </div>
                  <button class="btn-primary" onclick={() => (activeTab = "keys")}>New Key</button>
                </div>
              </div>
            </div>

            <div class="panel">
              <h2 class="panel-title" style="margin-bottom:10px">Daemon Configuration</h2>
              <div class="kv-row"><span class="kv-k">Platform</span><span class="kv-v mono">{status ? `${status.os} / ${status.arch}` : "—"}</span></div>
              <div class="kv-row"><span class="kv-k">Default Root</span><span class="kv-v mono">{status?.default_root ?? "—"}</span></div>
              <div class="kv-row"><span class="kv-k">Execution Mode</span><span class="kv-v mono">{status?.auto_accept ? "always-accept (turbo)" : "prompt"}</span></div>
              <div class="kv-row"><span class="kv-k">Encrypted Vault</span><span class="kv-v mono">AES-256-GCM · Argon2id</span></div>
            </div>

          {:else if activeTab === "tunnels"}
            <div class="page-head">
              <div>
                <h1 class="page-title">Tunnels &amp; Connectivity</h1>
                <p class="page-desc">Pick how remote AI clients reach 127.0.0.1:{status?.mcp_port ?? 55555}/mcp.</p>
              </div>
              <button class="btn" onclick={checkDeps}>Check CLI</button>
            </div>

            <div class="panel">
              <div class="seg">
                {#each FLOWS as flow}
                  <button
                    type="button"
                    class={selectedMode === flow.id ? "active" : ""}
                    onclick={() => (selectedMode = flow.id)}
                  >{flow.label}</button>
                {/each}
              </div>

              <div class="flow-box">
                <div class="flow-steps">
                  {#each activeFlow.steps as step, i}
                    <span class="flow-node mono">{step.replace("{port}", String(status?.mcp_port ?? 55555))}</span>
                    {#if i < activeFlow.steps.length - 1}
                      <span class="muted">›</span>
                    {/if}
                  {/each}
                </div>
                <div class="row" style="margin-top:10px">
                  <span class="badge">{activeFlow.badge}</span>
                  <span class="muted">{activeFlow.note}</span>
                </div>
                {#if depForActive}
                  <div class="row" style="margin-top:10px">
                    <span class="badge {depForActive.installed ? 'ok' : 'warn'}">
                      <span class="dot"></span>{depForActive.name}: {depForActive.installed ? "installed" : "missing"}
                    </span>
                    {#if !depForActive.installed}
                      <span class="mono muted">{depForActive.install_hint}</span>
                    {/if}
                  </div>
                {/if}
              </div>

              <form class="row" style="margin-top:14px" onsubmit={saveTunnel}>
                {#if selectedMode === "cloudflare-named"}
                  <input class="grow" placeholder="Permanent URL (e.g. https://pc.n1n4u.in)" bind:value={publicUrl} />
                  <input
                    class="grow"
                    type="password"
                    placeholder={tunnelInfo?.has_cloudflare_token ? "Token saved in vault (paste to replace)" : "Cloudflare tunnel token"}
                    bind:value={cfToken}
                  />
                {:else if selectedMode === "ngrok"}
                  <input class="grow" placeholder="Static domain (optional)" bind:value={ngrokDomain} />
                  <input
                    class="grow"
                    type="password"
                    placeholder={tunnelInfo?.has_ngrok_token ? "Authtoken saved (paste to replace)" : "ngrok authtoken"}
                    bind:value={ngrokToken}
                  />
                {/if}
                <button class="btn-primary" type="submit">Apply &amp; Restart</button>
                {#if notice}<span class="muted">{notice}</span>{/if}
              </form>
            </div>

          {:else if activeTab === "routes"}
            <div class="page-head">
              <div>
                <h1 class="page-title">Repo Routes</h1>
                <p class="page-desc">Hard-jailed single-folder MCP endpoints at /mcp/d/:slug.</p>
              </div>
            </div>

            <div class="panel">
              <form class="row" onsubmit={addRoute}>
                <input placeholder="slug (e.g. myapp)" bind:value={slug} />
                <input class="grow" placeholder="folder path" bind:value={routePath} />
                <label class="check-label"><input type="checkbox" bind:checked={readOnly} /> read-only</label>
                <button class="btn-primary" type="submit">Add Route</button>
              </form>
            </div>

            <div class="panel">
              {#if !Object.keys(routes).length}
                <div class="muted">No repo routes configured. Global /mcp stays active.</div>
              {:else}
                <table>
                  <thead><tr><th>Endpoint</th><th>Folder</th><th>Mode</th><th></th></tr></thead>
                  <tbody>
                    {#each Object.entries(routes) as [name, cfg]}
                      <tr>
                        <td class="mono">/mcp/d/{name}</td>
                        <td class="mono muted">{cfg.path}</td>
                        <td><span class="badge">{cfg.read_only ? "read-only" : "rw"}</span></td>
                        <td style="text-align:right">
                          <button class="btn-danger" onclick={() => removeRoute(name)}>Remove</button>
                        </td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              {/if}
            </div>

          {:else if activeTab === "keys"}
            <div class="page-head">
              <div>
                <h1 class="page-title">API Keys</h1>
                <p class="page-desc">Persisted Argon2id-hashed dcp- keys inside AES-256-GCM vault.enc.</p>
              </div>
            </div>

            <div class="panel">
              <form class="row" onsubmit={createKey}>
                <input placeholder="label" bind:value={keyLabel} />
                <input class="grow" placeholder="scope (* or d/slug)" bind:value={keyScope} />
                <select bind:value={keyTtl}>
                  <option value="never">never</option>
                  <option value="10m">10m</option>
                  <option value="24h">24h</option>
                  <option value="30d">30d</option>
                </select>
                <button class="btn-primary" type="submit">Create Key</button>
              </form>
              {#if newKey}
                <div class="key-reveal">
                  <span class="mono" style="word-break:break-all">{newKey}</span>
                  <button class="btn" onclick={() => copy(newKey, "key")}>{copied === "key" ? "Copied" : "Copy"}</button>
                </div>
              {/if}
            </div>

            <div class="panel">
              {#if !keys.length}
                <div class="muted">No API keys created yet.</div>
              {:else}
                <table>
                  <thead><tr><th>Prefix</th><th>Label</th><th>Scope</th><th></th></tr></thead>
                  <tbody>
                    {#each keys as k}
                      <tr>
                        <td class="mono">{k.prefix}…</td>
                        <td>{k.label}</td>
                        <td class="mono muted">{k.scope}</td>
                        <td style="text-align:right">
                          <button class="btn-danger" onclick={() => revokeKey(k.id)}>Revoke</button>
                        </td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              {/if}
            </div>

          {:else if activeTab === "audit"}
            <div class="page-head">
              <div>
                <h1 class="page-title">Audit Log</h1>
                <p class="page-desc">Recent MCP tool invocations (no file contents or secrets recorded).</p>
              </div>
              <button class="btn" onclick={refresh}>Refresh</button>
            </div>

            <div class="panel">
              {#if !audit.length}
                <div class="muted">No tool calls recorded yet.</div>
              {:else}
                <table>
                  <thead><tr><th>Timestamp</th><th>Route</th><th>Tool</th><th>Status</th></tr></thead>
                  <tbody>
                    {#each audit.slice(0, 50) as entry}
                      <tr>
                        <td class="mono muted">{entry.ts}</td>
                        <td class="mono">{entry.route ?? "—"}</td>
                        <td class="mono">{entry.tool ?? entry.event}</td>
                        <td><span class="badge {entry.ok ? 'ok' : 'warn'}">{entry.ok ? "ok" : "err"}</span></td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              {/if}
            </div>

          {:else if activeTab === "settings"}
            <div class="page-head">
              <div>
                <h1 class="page-title">Settings</h1>
                <p class="page-desc">Runtime policy flags persisted to config.toml.</p>
              </div>
            </div>

            <div class="panel">
              <div class="action-grid">
                <div class="action-card">
                  <div>
                    <div class="action-title">Sensitive Mode</div>
                    <div class="action-sub">strict redacts/blocks secrets; idc unlocks raw PC control.</div>
                  </div>
                  <div class="seg">
                    <button class={status?.sensitive_mode === "strict" ? "active" : ""} onclick={() => updateConfig({ sensitive_mode: "strict" })}>strict</button>
                    <button class={status?.sensitive_mode === "idc" ? "active" : ""} onclick={() => updateConfig({ sensitive_mode: "idc" })}>idc</button>
                  </div>
                </div>
                <div class="action-card">
                  <div>
                    <div class="action-title">Expose UI on MCP Port</div>
                    <div class="action-sub">Mount dashboard at /ui on :{status?.mcp_port ?? 55555}.</div>
                  </div>
                  <button class="btn" onclick={() => updateConfig({ expose_ui: !status?.expose_ui })}>
                    {status?.expose_ui ? "Enabled" : "Disabled"}
                  </button>
                </div>
              </div>
            </div>
          {/if}
        </div>
      </div>
    </div>
  </div>

  <!-- VS Code-inspired status bar -->
  <footer class="statusbar mono">
    <div class="sb-group">
      <span>◆ DCP · Device Control Protocol</span>
      <span class={status?.tunnel.connected ? "sb-ok" : "sb-warn"}>
        ● {status?.tunnel.connected ? "connected" : "reconnecting"}
      </span>
      <span>{status?.tunnel.mode ?? "local"}</span>
    </div>
    <div class="sb-group">
      <span>mcp:{status?.mcp_port ?? 55555}</span>
      <span>ui:{status?.admin_port ?? 5555}</span>
      <span>mode:{status?.sensitive_mode ?? "strict"}</span>
    </div>
  </footer>
</div>
