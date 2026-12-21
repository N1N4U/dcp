<script>
  import { onMount } from "svelte";

  const VIEWS = [
    { id: "overview", label: "Overview" },
    { id: "tunnels", label: "Tunnels" },
    { id: "routes", label: "Routes" },
    { id: "keys", label: "API Keys" },
    { id: "audit", label: "Audit Log" },
  ];

  // Exact requested order: local -> ngrok -> trycloudflare -> Cloudflared
  const FLOWS = [
    {
      id: "local",
      label: "Local / LAN",
      badge: "offline",
      desc: "Direct localhost or LAN access with no external tunnel.",
      dep: null,
    },
    {
      id: "ngrok",
      label: "ngrok",
      badge: "static optional",
      desc: "Optional reserved static domain. Authtoken saved in vault.enc.",
      dep: "ngrok",
    },
    {
      id: "cloudflare-quick",
      label: "trycloudflare",
      badge: "temp HTTPS",
      desc: "Instant free HTTPS URL with no account. Rotates on restart.",
      dep: "cloudflared",
    },
    {
      id: "cloudflare-named",
      label: "Cloudflared",
      badge: "permanent",
      desc: "Permanent custom domain via Cloudflare Tunnel (auto-retry 5s).",
      dep: "cloudflared",
    },
  ];

  let activeTab = $state("overview");
  let showPane = $state(true);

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
  let mcpUrl = $derived(
    status?.tunnel.public_url ?? `http://127.0.0.1:${status?.mcp_port ?? 55555}/mcp`
  );

  function fmtUptime(secs) {
    if (!secs && secs !== 0) return "—";
    if (secs < 60) return `${secs}s`;
    if (secs < 3600) return `${Math.floor(secs / 60)}m`;
    return `${Math.floor(secs / 3600)}h ${Math.floor((secs % 3600) / 60)}m`;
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
      // daemon reconnecting
    }
  }

  async function checkDeps() {
    deps = await fetch("/api/tunnel/check-deps", { method: "POST" }).then((r) => r.json());
  }

  async function saveTunnel(e) {
    e.preventDefault();
    notice = "Saving...";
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
    notice = res.ok ? `Switched to ${selectedMode}.` : `Error: ${res.error}`;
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
    setTimeout(() => (copied = ""), 1400);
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

<div class="workbench {showPane ? '' : 'pane-hidden'}">
  <!-- Far-left narrow icon rail -->
  <aside class="rail">
    <div class="rail-stack">
      <button class="rail-logo" title="Toggle inspector pane" onclick={() => (showPane = !showPane)}>
        <img src="/favicon.svg" alt="DCP" />
      </button>

      {#each VIEWS as v}
        <button
          class="rail-btn {activeTab === v.id ? 'active' : ''}"
          title={v.label}
          onclick={() => (activeTab = v.id)}
        >
          {#if v.id === "overview"}
            <svg class="ic" viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" /><rect x="14" y="3" width="7" height="7" /><rect x="14" y="14" width="7" height="7" /><rect x="3" y="14" width="7" height="7" /></svg>
          {:else if v.id === "tunnels"}
            <svg class="ic" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9" /><path d="M3.6 9h16.8M3.6 15h16.8M12 3a15 15 0 0 1 0 18M12 3a15 15 0 0 0 0 18" /></svg>
          {:else if v.id === "routes"}
            <svg class="ic" viewBox="0 0 24 24"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z" /></svg>
          {:else if v.id === "keys"}
            <svg class="ic" viewBox="0 0 24 24"><circle cx="8" cy="15" r="4" /><path d="M10.8 12.2L20 3M17 6l3 3" /></svg>
          {:else}
            <svg class="ic" viewBox="0 0 24 24"><polyline points="4 17 10 11 4 5" /><line x1="12" y1="19" x2="20" y2="19" /></svg>
          {/if}
        </button>
      {/each}
    </div>

    <div class="rail-stack">
      <button
        class="rail-btn {activeTab === 'settings' ? 'active' : ''}"
        title="Settings"
        onclick={() => (activeTab = "settings")}
      >
        <svg class="ic" viewBox="0 0 24 24"><circle cx="12" cy="12" r="3" /><path d="M19.4 15a1.6 1.6 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.6 1.6 0 0 0-1.8-.3 1.6 1.6 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.6 1.6 0 0 0-1-1.5 1.6 1.6 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.6 1.6 0 0 0 .3-1.8 1.6 1.6 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.6 1.6 0 0 0 1.5-1 1.6 1.6 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.6 1.6 0 0 0 1.8.3h.1a1.6 1.6 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.6 1.6 0 0 0 1 1.5 1.6 1.6 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.6 1.6 0 0 0-.3 1.8v.1a1.6 1.6 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.6 1.6 0 0 0-1.5 1z" /></svg>
      </button>
    </div>
  </aside>

  <!-- Secondary inspector pane (with rectangular status card pinned bottom-left) -->
  {#if showPane}
    <aside class="pane">
      <div class="pane-head">
        <div class="pane-brand">
          <span class="pane-title">DCP</span>
          <span class="pane-sub">Device Control Protocol</span>
        </div>
        <span class="tag">{status ? `v${status.version}` : "—"}</span>
      </div>

      <div class="pane-body">
        <div>
          <div class="pane-section-label">Active Endpoint</div>
          <div class="endpoint-box">
            <span class="endpoint-url">{mcpUrl}</span>
            <div class="row">
              <button class="btn btn-sm" onclick={() => copy(mcpUrl, "side")}>
                {copied === "side" ? "Copied" : "Copy URL"}
              </button>
              <button class="btn btn-sm" onclick={restartTunnel}>Restart</button>
            </div>
          </div>
        </div>

        <div>
          <div class="pane-section-label">Policy Mode</div>
          <div class="mode-switch">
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

        <div>
          <div class="pane-section-label">Runtime</div>
          <div class="stat-list">
            <div class="stat-item"><span>MCP Port</span><span>{status?.mcp_port ?? 55555}</span></div>
            <div class="stat-item"><span>UI Port</span><span>{status?.admin_port ?? 5555}</span></div>
            <div class="stat-item"><span>Sessions</span><span>{status?.active_sessions ?? 0}</span></div>
            <div class="stat-item"><span>Routes</span><span>{Object.keys(routes).length}</span></div>
            <div class="stat-item"><span>API Keys</span><span>{keys.length}</span></div>
            <div class="stat-item"><span>Uptime</span><span>{fmtUptime(status?.uptime_secs)}</span></div>
            <div class="stat-item"><span>Wakes</span><span>{status?.tunnel.wake_events ?? 0}</span></div>
            <div class="stat-item"><span>Retry</span><span>{status?.retry_interval_secs ?? 5}s</span></div>
          </div>
        </div>
      </div>

      <!-- Moved from top-right to bottom-left as rectangular card with slight corner radius -->
      <div class="pane-foot">
        <div class="status-rect {status?.tunnel.connected ? 'ok' : 'warn'}">
          <span class="status-dot"></span>
          <span>
            {status ? (status.tunnel.connected ? "Connected" : "Reconnecting") : "Offline"}
            · {status?.tunnel.mode ?? "local"}
          </span>
        </div>
      </div>
    </aside>
  {/if}

  <!-- Main stage -->
  <main class="stage">
    <div class="stage-inner">
      {#if activeTab === "overview"}
        <div class="view-head">
          <div>
            <h1>Overview</h1>
            <p>{status ? `${status.os} / ${status.arch} · root ${status.default_root}` : "Connecting to local DCP daemon..."}</p>
          </div>
          <button class="btn-primary" onclick={() => (activeTab = "keys")}>New API Key</button>
        </div>

        <div class="block">
          <div class="block-label">Connection Pipeline</div>
          <div class="pipeline">
            <div class="pipe-step">
              <span class="pipe-k">Client</span>
              <span class="pipe-v">Gemini / Claude / CLI</span>
            </div>
            <div class="pipe-step">
              <span class="pipe-k">Tunnel</span>
              <span class="pipe-v">{status?.tunnel.mode ?? "local"}</span>
            </div>
            <div class="pipe-step">
              <span class="pipe-k">MCP + Auth</span>
              <span class="pipe-v">127.0.0.1:{status?.mcp_port ?? 55555}</span>
            </div>
            <div class="pipe-step">
              <span class="pipe-k">Vault</span>
              <span class="pipe-v">AES-256-GCM</span>
            </div>
          </div>
        </div>

        <div class="block">
          <div class="block-label">Quick Connect</div>
          <div class="snippet-row">
            <div>
              <div class="snippet-name">Gemini Web (OAuth)</div>
              <div class="snippet-val">{mcpUrl}</div>
            </div>
            <button class="btn btn-sm" onclick={() => copy(mcpUrl, "gw")}>
              {copied === "gw" ? "Copied" : "Copy"}
            </button>
          </div>
          <div class="snippet-row">
            <div>
              <div class="snippet-name">URL-only (Claude / ChatGPT)</div>
              <div class="snippet-val">{mcpUrl}?access_token=dcp-YOUR_KEY</div>
            </div>
            <button class="btn btn-sm" onclick={() => copy(`${mcpUrl}?access_token=dcp-YOUR_KEY`, "url")}>
              {copied === "url" ? "Copied" : "Copy"}
            </button>
          </div>
          <div class="snippet-row">
            <div>
              <div class="snippet-name">Health Check</div>
              <div class="snippet-val">{mcpUrl.replace(/\/mcp$/, "")}/health</div>
            </div>
            <button class="btn btn-sm" onclick={() => copy(`${mcpUrl.replace(/\/mcp$/, "")}/health`, "hl")}>
              {copied === "hl" ? "Copied" : "Copy"}
            </button>
          </div>
        </div>

        <div class="block">
          <div class="block-label">Recent Activity</div>
          {#if !audit.length}
            <div class="muted">No MCP tool calls yet.</div>
          {:else}
            <table>
              <thead><tr><th>Time</th><th>Route</th><th>Tool</th><th>Result</th></tr></thead>
              <tbody>
                {#each audit.slice(0, 8) as entry}
                  <tr>
                    <td class="mono muted">{entry.ts}</td>
                    <td class="mono">{entry.route ?? "global"}</td>
                    <td class="mono">{entry.tool ?? entry.event}</td>
                    <td><span class="tag {entry.ok ? 'ok' : 'warn'}">{entry.ok ? "ok" : "err"}</span></td>
                  </tr>
                {/each}
              </tbody>
            </table>
          {/if}
        </div>

      {:else if activeTab === "tunnels"}
        <div class="view-head">
          <div>
            <h1>Tunnels</h1>
            <p>Choose how AI clients reach 127.0.0.1:{status?.mcp_port ?? 55555}/mcp.</p>
          </div>
          <button class="btn" onclick={checkDeps}>Check CLI</button>
        </div>

        <div class="mode-list">
          {#each FLOWS as flow}
            <button
              type="button"
              class="mode-option {selectedMode === flow.id ? 'active' : ''}"
              onclick={() => (selectedMode = flow.id)}
            >
              <div>
                <div class="mode-title">{flow.label}</div>
                <div class="mode-desc">{flow.desc}</div>
              </div>
              <span class="tag">{flow.badge}</span>
            </button>
          {/each}
        </div>

        {#if depForActive}
          <div class="row" style="margin-bottom:14px">
            <span class="tag {depForActive.installed ? 'ok' : 'warn'}">
              {depForActive.name}: {depForActive.installed ? "installed" : "missing"}
            </span>
            {#if !depForActive.installed}
              <span class="mono muted">{depForActive.install_hint}</span>
            {/if}
          </div>
        {/if}

        <form class="row" onsubmit={saveTunnel}>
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

      {:else if activeTab === "routes"}
        <div class="view-head">
          <div>
            <h1>Repo Routes</h1>
            <p>Hard-jailed single-folder MCP endpoints at /mcp/d/:slug.</p>
          </div>
        </div>

        <form class="row" style="margin-bottom:18px" onsubmit={addRoute}>
          <input placeholder="slug (e.g. myapp)" bind:value={slug} />
          <input class="grow" placeholder="folder path" bind:value={routePath} />
          <label class="check-label"><input type="checkbox" bind:checked={readOnly} /> read-only</label>
          <button class="btn-primary" type="submit">Add Route</button>
        </form>

        {#if !Object.keys(routes).length}
          <div class="muted">No repo routes added yet. Global /mcp stays active.</div>
        {:else}
          <table>
            <thead><tr><th>Endpoint</th><th>Folder</th><th>Access</th><th></th></tr></thead>
            <tbody>
              {#each Object.entries(routes) as [name, cfg]}
                <tr>
                  <td class="mono">/mcp/d/{name}</td>
                  <td class="mono muted">{cfg.path}</td>
                  <td><span class="tag">{cfg.read_only ? "ro" : "rw"}</span></td>
                  <td style="text-align:right">
                    <button class="btn-danger" onclick={() => removeRoute(name)}>Remove</button>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        {/if}

      {:else if activeTab === "keys"}
        <div class="view-head">
          <div>
            <h1>API Keys</h1>
            <p>Argon2id-hashed dcp- keys persisted in AES-256-GCM vault.enc.</p>
          </div>
        </div>

        <form class="row" style="margin-bottom:12px" onsubmit={createKey}>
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
          <div class="reveal" style="margin-bottom:18px">
            <span class="mono" style="word-break:break-all">{newKey}</span>
            <button class="btn btn-sm" onclick={() => copy(newKey, "key")}>{copied === "key" ? "Copied" : "Copy"}</button>
          </div>
        {/if}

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

      {:else if activeTab === "audit"}
        <div class="view-head">
          <div>
            <h1>Audit Log</h1>
            <p>MCP tool execution history (no file contents or secrets).</p>
          </div>
          <button class="btn" onclick={refresh}>Refresh</button>
        </div>

        {#if !audit.length}
          <div class="muted">No tool calls recorded yet.</div>
        {:else}
          <table>
            <thead><tr><th>Timestamp</th><th>Route</th><th>Tool</th><th>Result</th></tr></thead>
            <tbody>
              {#each audit.slice(0, 50) as entry}
                <tr>
                  <td class="mono muted">{entry.ts}</td>
                  <td class="mono">{entry.route ?? "global"}</td>
                  <td class="mono">{entry.tool ?? entry.event}</td>
                  <td><span class="tag {entry.ok ? 'ok' : 'warn'}">{entry.ok ? "ok" : "err"}</span></td>
                </tr>
              {/each}
            </tbody>
          </table>
        {/if}

      {:else if activeTab === "settings"}
        <div class="view-head">
          <div>
            <h1>Settings</h1>
            <p>Policy settings persisted in config.toml.</p>
          </div>
        </div>

        <div class="setting-row">
          <div>
            <div class="snippet-name">Sensitive Mode</div>
            <div class="mode-desc">strict redacts/blocks secrets; idc gives full raw access (auth still active).</div>
          </div>
          <div class="mode-switch" style="width:140px">
            <button class={status?.sensitive_mode === "strict" ? "active" : ""} onclick={() => updateConfig({ sensitive_mode: "strict" })}>strict</button>
            <button class={status?.sensitive_mode === "idc" ? "active" : ""} onclick={() => updateConfig({ sensitive_mode: "idc" })}>idc</button>
          </div>
        </div>

        <div class="setting-row">
          <div>
            <div class="snippet-name">Expose UI on MCP Port</div>
            <div class="mode-desc">Serve this dashboard under /ui on port {status?.mcp_port ?? 55555}.</div>
          </div>
          <button class="btn" onclick={() => updateConfig({ expose_ui: !status?.expose_ui })}>
            {status?.expose_ui ? "Enabled" : "Disabled"}
          </button>
        </div>

        <div class="setting-row">
          <div>
            <div class="snippet-name">Auto-Accept (Turbo)</div>
            <div class="mode-desc">Always accept tool calls without extra local approval dialogs.</div>
          </div>
          <span class="tag ok">{status?.auto_accept ? "on" : "off"}</span>
        </div>
      {/if}
    </div>
  </main>
</div>
