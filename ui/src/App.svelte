<script>
  import { onMount } from "svelte";

  const ADMIN_TOKEN =
    document.querySelector('meta[name="dcp-admin-token"]')?.getAttribute("content") ?? "";

  function apiFetch(url, options = {}) {
    const headers = { ...(options.headers ?? {}) };
    if (ADMIN_TOKEN) headers["x-dcp-admin"] = ADMIN_TOKEN;
    return fetch(url, { ...options, headers });
  }

  // Exact tunnel order: Local -> ngrok -> trycloudflare -> Cloudflared
  const FLOWS = [
    { id: "local", short: "Local", label: "Local / LAN", badge: "offline", desc: "Direct localhost or LAN access.", dep: null },
    { id: "ngrok", short: "ngrok", label: "ngrok", badge: "static optional", desc: "Reserved static domain; token encrypted in vault.enc.", dep: "ngrok" },
    { id: "cloudflare-quick", short: "trycf", label: "trycloudflare", badge: "temp HTTPS", desc: "Free temporary HTTPS URL; no account required.", dep: "cloudflared" },
    { id: "cloudflare-named", short: "Cloudflared", label: "Cloudflared", badge: "permanent", desc: "Permanent custom domain; auto-retry every 5s.", dep: "cloudflared" },
  ];

  let activeTab = $state("endpoints");
  let selectedEp = $state("global");
  let dialog = $state(null); // null | "copy" | "route" | "key"
  let flowing = $state(false);
  let flowTimer = null;
  let tunnelBusy = $state(false);

  function triggerFlow() {
    flowing = false;
    clearTimeout(flowTimer);
    requestAnimationFrame(() => {
      flowing = true;
      flowTimer = setTimeout(() => (flowing = false), 1800);
    });
  }

  let status = $state(null);
  let tunnelInfo = $state(null);
  let routes = $state({});
  let keys = $state([]);
  let audit = $state([]);
  let deps = $state([]);
  let newKey = $state("");
  let notice = $state("");
  let copied = $state("");
  let updateInfo = $state(null);
  let updateBusy = $state(false);
  let installMsg = $state("");
  let expandedAudit = $state({});

  function toggleAudit(key) {
    expandedAudit = { ...expandedAudit, [key]: !expandedAudit[key] };
  }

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
  let depForActive = $derived(activeFlow.dep ? deps.find((d) => d.name === activeFlow.dep) : null);
  let baseUrl = $derived(
    status?.tunnel.public_url ?? `http://127.0.0.1:${status?.mcp_port ?? 55555}/dcp`
  );
  let displayHost = $derived(
    baseUrl.replace(/^https?:\/\//, "")
  );
  let activeEpLabel = $derived(
    selectedEp === "global" ? displayHost : `/dcp/d/${selectedEp}`
  );
  let activeFullUrl = $derived(
    selectedEp === "global" ? baseUrl : `${baseUrl}/d/${selectedEp}`
  );
  let tunnelShortLabel = $derived(
    FLOWS.find((f) => f.id === status?.tunnel.mode)?.label ?? (status?.tunnel.mode ?? "local")
  );

  function fmtUptime(secs) {
    if (!secs && secs !== 0) return "—";
    if (secs < 60) return `${secs}s`;
    if (secs < 3600) return `${Math.floor(secs / 60)}m`;
    const h = Math.floor(secs / 3600);
    const m = Math.floor((secs % 3600) / 60);
    return `${h}h ${m}m`;
  }

  function fmtTime(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? iso : d.toLocaleTimeString();
  }

  async function refresh() {
    try {
      const [s, t, r, k, a] = await Promise.all([
        apiFetch("/api/status").then((res) => res.json()),
        apiFetch("/api/tunnel").then((res) => res.json()),
        apiFetch("/api/routes").then((res) => res.json()),
        apiFetch("/api/keys").then((res) => res.json()),
        apiFetch("/api/audit").then((res) => res.json()),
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
    deps = await apiFetch("/api/tunnel/check-deps", { method: "POST" }).then((r) => r.json());
  }

  async function installDep(name) {
    installMsg = `Installing ${name}...`;
    const res = await apiFetch("/api/tunnel/install-dep", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name }),
    }).then((r) => r.json());
    installMsg = res.ok ? res.message : res.error;
    await checkDeps();
  }

  async function checkUpdate() {
    updateBusy = true;
    try {
      updateInfo = await apiFetch("/api/update/check").then((r) => r.json());
    } finally {
      updateBusy = false;
    }
  }

  async function downloadUpdate() {
    updateBusy = true;
    try {
      const res = await apiFetch("/api/update/download", { method: "POST" }).then((r) => r.json());
      notice = res.ok ? `Downloaded & verified: ${res.path}` : `Update error: ${res.error}`;
    } finally {
      updateBusy = false;
    }
  }

  async function saveTunnel(e) {
    e?.preventDefault();
    notice = "Applying...";
    const res = await apiFetch("/api/tunnel/configure", {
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
    setTimeout(() => (notice = ""), 3000);
  }

  async function switchModeQuick(mode) {
    selectedMode = mode;
    await apiFetch("/api/tunnel/configure", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mode, restart: true }),
    });
    await refresh();
  }

  async function stopTunnel() {
    tunnelBusy = true;
    try {
      await apiFetch("/api/tunnel/stop", { method: "POST" });
      await refresh();
    } finally {
      tunnelBusy = false;
    }
  }

  async function restartTunnel() {
    tunnelBusy = true;
    try {
      await apiFetch("/api/tunnel/restart", { method: "POST" });
      await refresh();
    } finally {
      tunnelBusy = false;
    }
  }

  async function addRoute(e) {
    e.preventDefault();
    if (!slug.trim() || !routePath.trim()) return;
    await apiFetch("/api/routes", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ slug: slug.trim(), path: routePath.trim(), read_only: readOnly }),
    });
    slug = "";
    routePath = "";
    readOnly = false;
    dialog = null;
    await refresh();
  }

  async function removeRoute(target) {
    await apiFetch(`/api/routes/${encodeURIComponent(target)}`, { method: "DELETE" });
    if (selectedEp === target) selectedEp = "global";
    await refresh();
  }

  async function createKey(e) {
    e.preventDefault();
    const res = await apiFetch("/api/keys", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ label: keyLabel.trim(), scope: keyScope.trim(), ttl: keyTtl }),
    }).then((r) => r.json());
    if (res.key) newKey = res.key;
    await refresh();
  }

  async function revokeKey(id) {
    await apiFetch(`/api/keys/${encodeURIComponent(id)}`, { method: "DELETE" });
    await refresh();
  }

  async function updateConfig(patch) {
    await apiFetch("/api/config", {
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
    checkUpdate();
    const evUrl = ADMIN_TOKEN
      ? `/api/events?admin_token=${encodeURIComponent(ADMIN_TOKEN)}`
      : "/api/events";
    const es = new EventSource(evUrl);
    es.onmessage = (ev) => {
      if (typeof ev.data === "string" && (ev.data.startsWith("tool:") || ev.data.startsWith("mcp_init:"))) {
        triggerFlow();
      }
      refresh();
    };
    const iv = setInterval(async () => {
      try {
        status = await apiFetch("/api/status").then((res) => res.json());
      } catch {
        // ignore transient error
      }
    }, 1000);
    const updateIv = setInterval(checkUpdate, 5 * 60 * 1000);
    return () => {
      es.close();
      clearInterval(iv);
      clearInterval(updateIv);
    };
  });
</script>

<div class="workbench">
  <!-- Far-left Icon Rail -->
  <aside class="rail">
    <div class="rail-stack">
      <button class="rail-logo" title="Endpoints" onclick={() => (activeTab = "endpoints")}>
        <img src="/logo.png" alt="DCP" />
      </button>

      <button class="rail-btn {activeTab === 'tunnels' ? 'active' : ''}" title="Tunnels" onclick={() => (activeTab = "tunnels")}>
        <svg class="ic" viewBox="0 0 24 24"><circle cx="12" cy="5" r="2.5" /><circle cx="5" cy="19" r="2.5" /><circle cx="19" cy="19" r="2.5" /><path d="M12 7.5V12m0 0L6.5 17M12 12l5.5 5" /></svg>
      </button>
      <button class="rail-btn {activeTab === 'keys' ? 'active' : ''}" title="API Keys" onclick={() => (activeTab = "keys")}>
        <svg class="ic" viewBox="0 0 24 24"><circle cx="8" cy="15" r="4" /><path d="M10.8 12.2L20 3M17 6l3 3" /></svg>
      </button>
      <button class="rail-btn {activeTab === 'audit' ? 'active' : ''}" title="Audit Log" onclick={() => (activeTab = "audit")}>
        <svg class="ic" viewBox="0 0 24 24"><polyline points="4 17 10 11 4 5" /><line x1="12" y1="19" x2="20" y2="19" /></svg>
      </button>
    </div>

    <div class="rail-stack">
      <button class="rail-btn {activeTab === 'settings' ? 'active' : ''}" title="Settings" onclick={() => (activeTab = "settings")}>
        <svg class="ic" viewBox="0 0 24 24"><circle cx="12" cy="12" r="3" /><path d="M19.4 15a1.6 1.6 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.6 1.6 0 0 0-1.8-.3 1.6 1.6 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.6 1.6 0 0 0-1-1.5 1.6 1.6 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.6 1.6 0 0 0 .3-1.8 1.6 1.6 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.6 1.6 0 0 0 1.5-1 1.6 1.6 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.6 1.6 0 0 0 1.8.3h.1a1.6 1.6 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.6 1.6 0 0 0 1 1.5 1.6 1.6 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.6 1.6 0 0 0-.3 1.8v.1a1.6 1.6 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.6 1.6 0 0 0-1.5 1z" /></svg>
      </button>
    </div>
  </aside>

  <!-- Left Endpoints & Policy Sidebar (Concept A) -->
  <aside class="pane">
    <div class="pane-head">
      <div>
        <div class="brand-title">DCP</div>
        <div class="brand-sub">Device Control Protocol</div>
      </div>
    </div>

    <div class="pane-body">
      <div>
        <div class="pane-label">Endpoints</div>
        <div class="ep-list">
          <button
            class="ep-item {selectedEp === 'global' ? 'active' : ''}"
            onclick={() => { selectedEp = "global"; activeTab = "endpoints"; }}
          >
            <span class="ep-dot {status?.tunnel.connected ? 'live' : ''}"></span>
            <span class="ep-text">{displayHost}</span>
          </button>

          {#each Object.keys(routes) as name}
            <button
              class="ep-item {selectedEp === name ? 'active' : ''}"
              onclick={() => { selectedEp = name; activeTab = "endpoints"; }}
            >
              <span class="ep-dot"></span>
              <span class="ep-text">/dcp/d/{name}</span>
            </button>
          {/each}
        </div>
      </div>

      <div class="mode-switch">
        <button class={status?.sensitive_mode === "strict" ? "active" : ""} onclick={() => updateConfig({ sensitive_mode: "strict" })}>strict</button>
        <button class={status?.sensitive_mode === "idc" ? "active" : ""} onclick={() => updateConfig({ sensitive_mode: "idc" })}>idc</button>
      </div>
    </div>

    <!-- Bottom-left update button + rectangular status card -->
    <div class="pane-foot">
      {#if updateInfo?.update_available && updateInfo?.asset}
        <button class="btn-primary update-pill" disabled={updateBusy} onclick={downloadUpdate}>
          {updateBusy ? "Updating..." : "Install Update"}
        </button>
      {/if}
      <button
        class="status-rect {status?.tunnel.connected ? '' : 'warn'}"
        title="Go to Endpoints"
        onclick={() => (activeTab = "endpoints")}
      >
        <span class="s-dot"></span>
        <span>
          {status ? (status.tunnel.connected ? "Connected" : "Reconnecting") : "Offline"}
          · {tunnelShortLabel}
        </span>
      </button>
    </div>
  </aside>

  <!-- Main Stage -->
  <div class="stage-col">
    <header class="stage-bar">
      <div class="crumb">
        <span class="crumb-dim">{activeTab}</span>
        <span class="crumb-sep">/</span>
        <span class="crumb-cur">{activeTab === "endpoints" ? activeEpLabel : activeTab}</span>
      </div>
      <div class="row">
        {#if activeTab === "endpoints"}
          <button
            class="btn"
            disabled={tunnelBusy}
            onclick={() => (status?.tunnel.connected ? stopTunnel() : restartTunnel())}
          >
            {status?.tunnel.connected ? "Stop" : "Start"}
          </button>
          <button class="btn" disabled={tunnelBusy} onclick={restartTunnel}>Restart</button>
          <button class="btn" onclick={() => (dialog = "copy")}>Copy URL</button>
          <button class="btn-primary" onclick={() => (dialog = "route")}>+ Route</button>
        {:else if activeTab === "keys"}
          <button class="btn-primary" onclick={() => { newKey = ""; dialog = "key"; }}>+ New Key</button>
        {:else if activeTab === "tunnels"}
          <button
            class="btn"
            disabled={tunnelBusy}
            onclick={() => (status?.tunnel.connected ? stopTunnel() : restartTunnel())}
          >
            {status?.tunnel.connected ? "Stop" : "Start"}
          </button>
          <button class="btn" disabled={tunnelBusy} onclick={restartTunnel}>Restart</button>
          <button class="btn" onclick={checkDeps}>Check CLI</button>
        {:else if activeTab === "audit"}
          <button class="btn" onclick={refresh}>Refresh</button>
        {/if}
      </div>
    </header>

    <div class="stage-scroll">
      <div class="stage-inner">
        {#if activeTab === "endpoints"}
          <!-- Architecture Pipeline (Concept A + live left-to-right glow) -->
          <section class="card">
            <div class="row" style="justify-content:space-between;margin-bottom:14px">
              <div class="card-label" style="margin:0">Architecture Pipeline</div>
              <button class="btn" style="padding:3px 10px;font-size:11px" onclick={triggerFlow}>Test Pulse</button>
            </div>
            <div class="pipeline-row {flowing ? 'flowing' : ''}">
              <div class="pipe-node node-1">
                <svg class="ic" viewBox="0 0 24 24"><rect x="6" y="6" width="12" height="12" rx="2" /><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4" /></svg>
                <div>
                  <div class="pipe-node-title">AI Client</div>
                  <div class="pipe-node-sub">Gemini / Claude / CLI</div>
                </div>
              </div>
              <div class="pipe-link link-1"><span class="pulse-beam"></span></div>
              <div class="pipe-node node-2">
                <svg class="ic" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9" /><path d="M3.6 9h16.8M3.6 15h16.8" /></svg>
                <div>
                  <div class="pipe-node-title">{tunnelShortLabel}</div>
                  <div class="pipe-node-sub">Tunnel</div>
                </div>
              </div>
              <div class="pipe-link link-2"><span class="pulse-beam"></span></div>
              <div class="pipe-node node-3 highlight">
                <img src="/logo.png" alt="DCP" style="width:22px;height:22px;flex-shrink:0" />
                <div>
                  <div class="pipe-node-title">DCP :{status?.mcp_port ?? 55555}</div>
                  <div class="pipe-node-sub">Rust Server</div>
                </div>
              </div>
              <div class="pipe-link link-3"><span class="pulse-beam"></span></div>
              <div class="pipe-node node-4">
                <svg class="ic" viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="12" rx="2" /><line x1="8" y1="20" x2="16" y2="20" /><line x1="12" y1="16" x2="12" y2="20" /></svg>
                <div>
                  <div class="pipe-node-title">{status?.hostname ?? "This PC"}</div>
                  <div class="pipe-node-sub">{status ? `${status.os} / ${status.arch}` : "Local Host"}</div>
                </div>
              </div>
            </div>
          </section>

          <!-- 4-Cell Metric Strip (Uptime, RAM, CPU .00%, Keys) -->
          <section class="metric-strip">
            <div class="metric-cell">
              <div class="metric-k">Uptime</div>
              <div class="metric-v">{fmtUptime(status?.uptime_secs)}</div>
            </div>
            <div class="metric-cell">
              <div class="metric-k">RAM</div>
              <div class="metric-v">{status ? `${Number(status.ram_mb ?? 0).toFixed(1)} MB` : "—"}</div>
            </div>
            <div class="metric-cell">
              <div class="metric-k">CPU</div>
              <div class="metric-v">{status ? `${Number(status.cpu_pct ?? 0).toFixed(2)}%` : "—"}</div>
            </div>
            <div class="metric-cell">
              <div class="metric-k">Keys</div>
              <div class="metric-v">{keys.length} loaded</div>
            </div>
          </section>

          {#if selectedEp !== "global" && routes[selectedEp]}
            <section class="card">
              <div class="row" style="justify-content:space-between">
                <div>
                  <div class="card-label" style="margin-bottom:4px">Jailed Folder</div>
                  <div class="mono" style="color:#fff">{routes[selectedEp].path}</div>
                </div>
                <div class="row">
                  <span class="pill-tag">{routes[selectedEp].read_only ? "ro" : "rw"}</span>
                  <button class="btn-danger" onclick={() => removeRoute(selectedEp)}>Remove</button>
                </div>
              </div>
            </section>
          {/if}

          <!-- Recent MCP Tool Calls (expandable dropdown inspector) -->
          <section class="table-card">
            <div class="table-head">
              <h2>Recent MCP Tool Calls</h2>
              <button class="btn" onclick={refresh}>Refresh</button>
            </div>
            {#if !audit.length}
              <div class="muted" style="padding:18px">No tool calls recorded yet.</div>
            {:else}
              <div class="audit-list">
                {#each audit.slice(0, 12) as entry, idx}
                  {@const key = `ov-${entry.ts}-${idx}`}
                  <div class="audit-item">
                    <button type="button" class="audit-row" onclick={() => toggleAudit(key)}>
                      <span class="audit-chev {expandedAudit[key] ? 'open' : ''}">›</span>
                      <span class="mono" style="color:#fff">{entry.tool ?? entry.event}</span>
                      <span class="mono muted">{fmtTime(entry.ts)}</span>
                      <span><span class={entry.ok ? "pill-ok" : "pill-warn"}>{entry.ok ? "ok" : "err"}</span></span>
                      <span class="mono muted" style="text-align:right">{entry.duration_ms != null ? `${entry.duration_ms}ms` : "—"}</span>
                    </button>
                    {#if expandedAudit[key]}
                      <div class="audit-detail">
                        <div class="muted" style="font-size:11px">Route: <span class="mono">{entry.route ?? "global"}</span></div>
                        {#if entry.args}
                          <div>
                            <div class="audit-meta-label">Request / Arguments</div>
                            <pre class="audit-pre">{entry.args}</pre>
                          </div>
                        {/if}
                        {#if entry.detail}
                          <div>
                            <div class="audit-meta-label">Error</div>
                            <pre class="audit-pre err">{entry.detail}</pre>
                          </div>
                        {:else if entry.output}
                          <div>
                            <div class="audit-meta-label">Output</div>
                            <pre class="audit-pre">{entry.output}</pre>
                          </div>
                        {:else if !entry.args}
                          <div class="muted" style="font-size:12px">No detailed payload captured (recorded on an older build).</div>
                        {/if}
                      </div>
                    {/if}
                  </div>
                {/each}
              </div>
            {/if}
          </section>

        {:else if activeTab === "tunnels"}
          <section class="card">
            <div class="card-label">Tunnel Mode</div>
            <div class="mode-list">
              {#each FLOWS as flow}
                <button
                  type="button"
                  class="mode-row {selectedMode === flow.id ? 'active' : ''}"
                  onclick={() => (selectedMode = flow.id)}
                >
                  <div>
                    <div style="font-weight:600;color:#fff">{flow.label}</div>
                    <div class="muted" style="font-size:12px">{flow.desc}</div>
                  </div>
                  <span class="pill-tag">{flow.badge}</span>
                </button>
              {/each}
            </div>

            {#if depForActive}
              <div class="row" style="margin-bottom:12px">
                <span class={depForActive.installed ? "pill-ok" : "pill-warn"}>
                  {depForActive.name}: {depForActive.installed ? "installed" : "missing"}
                </span>
                {#if !depForActive.installed}
                  <button class="btn" type="button" onclick={() => installDep(depForActive.name)}>Auto-Install {depForActive.name}</button>
                  <span class="mono muted">{depForActive.install_hint}</span>
                {/if}
                {#if installMsg}<span class="muted">{installMsg}</span>{/if}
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
          </section>

        {:else if activeTab === "keys"}
          <section class="table-card">
            <div class="table-head"><h2>API Keys (dcp- · Argon2id)</h2></div>
            {#if !keys.length}
              <div class="muted" style="padding:18px">No API keys created yet.</div>
            {:else}
              <table>
                <thead><tr><th>Name</th><th>Scope</th><th>Prefix</th><th></th></tr></thead>
                <tbody>
                  {#each keys as k}
                    <tr>
                      <td style="color:#fff;font-weight:500">{k.label}</td>
                      <td class="mono muted">{k.scope}</td>
                      <td class="mono muted">{k.prefix}…</td>
                      <td style="text-align:right">
                        <button class="btn-danger" onclick={() => revokeKey(k.id)}>Revoke</button>
                      </td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            {/if}
          </section>

        {:else if activeTab === "audit"}
          <section class="table-card">
            <div class="table-head">
              <h2>Audit Log</h2>
              <span class="muted" style="font-size:12px">Click any row to inspect request &amp; output</span>
            </div>
            {#if !audit.length}
              <div class="muted" style="padding:18px">No tool calls recorded yet.</div>
            {:else}
              <div class="audit-list">
                {#each audit.slice(0, 50) as entry, idx}
                  {@const key = `au-${entry.ts}-${idx}`}
                  <div class="audit-item">
                    <button type="button" class="audit-row" onclick={() => toggleAudit(key)}>
                      <span class="audit-chev {expandedAudit[key] ? 'open' : ''}">›</span>
                      <span class="mono" style="color:#fff">{entry.tool ?? entry.event}</span>
                      <span class="mono muted">{fmtTime(entry.ts)}</span>
                      <span><span class={entry.ok ? "pill-ok" : "pill-warn"}>{entry.ok ? "ok" : "err"}</span></span>
                      <span class="mono muted" style="text-align:right">{entry.duration_ms != null ? `${entry.duration_ms}ms` : "—"}</span>
                    </button>
                    {#if expandedAudit[key]}
                      <div class="audit-detail">
                        <div class="muted" style="font-size:11px">Route: <span class="mono">{entry.route ?? "global"}</span></div>
                        {#if entry.args}
                          <div>
                            <div class="audit-meta-label">Request / Arguments</div>
                            <pre class="audit-pre">{entry.args}</pre>
                          </div>
                        {/if}
                        {#if entry.detail}
                          <div>
                            <div class="audit-meta-label">Error</div>
                            <pre class="audit-pre err">{entry.detail}</pre>
                          </div>
                        {:else if entry.output}
                          <div>
                            <div class="audit-meta-label">Output</div>
                            <pre class="audit-pre">{entry.output}</pre>
                          </div>
                        {:else if !entry.args}
                          <div class="muted" style="font-size:12px">No detailed payload captured (recorded on an older build).</div>
                        {/if}
                      </div>
                    {/if}
                  </div>
                {/each}
              </div>
            {/if}
          </section>

        {:else if activeTab === "settings"}
          <section class="card">
            <div class="card-label">Policy &amp; Runtime</div>
            <div class="row" style="justify-content:space-between;padding:10px 0;border-bottom:1px solid var(--line)">
              <div>
                <div style="color:#fff;font-weight:500">Sensitive Mode</div>
                <div class="muted" style="font-size:12px">strict redacts/blocks secrets; idc gives full raw access.</div>
              </div>
              <div class="mode-switch" style="width:140px">
                <button class={status?.sensitive_mode === "strict" ? "active" : ""} onclick={() => updateConfig({ sensitive_mode: "strict" })}>strict</button>
                <button class={status?.sensitive_mode === "idc" ? "active" : ""} onclick={() => updateConfig({ sensitive_mode: "idc" })}>idc</button>
              </div>
            </div>
            <div class="row" style="justify-content:space-between;padding:10px 0;border-bottom:1px solid var(--line)">
              <div>
                <div style="color:#fff;font-weight:500">Default Tool Profile</div>
                <div class="muted" style="font-size:12px">Auto-hides unavailable OS/CLI tools. Shorthands: /dcp/coding, /ops, /db, /desktop, /full.</div>
              </div>
              <select
                value={status?.default_profile ?? "full"}
                onchange={(e) => updateConfig({ default_profile: e.currentTarget.value })}
                style="min-width:160px"
              >
                <option value="full">full (14–18 tools)</option>
                <option value="coding">coding (9 tools)</option>
                <option value="ops">ops (no desktop)</option>
                <option value="db">db (databases)</option>
                <option value="desktop">desktop (GUI + CDP)</option>
              </select>
            </div>
            <div class="row" style="justify-content:space-between;padding:10px 0;border-bottom:1px solid var(--line)">
              <div>
                <div style="color:#fff;font-weight:500">Expose UI on MCP Port</div>
                <div class="muted" style="font-size:12px">Serve this dashboard under /ui on :{status?.mcp_port ?? 55555}.</div>
              </div>
              <button class="btn" onclick={() => updateConfig({ expose_ui: !status?.expose_ui })}>
                {status?.expose_ui ? "Enabled" : "Disabled"}
              </button>
            </div>
            <div class="row" style="justify-content:space-between;padding:10px 0;border-bottom:1px solid var(--line)">
              <div>
                <div style="color:#fff;font-weight:500">Auto-Accept (Turbo)</div>
                <div class="muted" style="font-size:12px">Execute MCP tool calls without local approval popups.</div>
              </div>
              <span class="pill-ok">{status?.auto_accept ? "on" : "off"}</span>
            </div>
            <div class="row" style="justify-content:space-between;padding:10px 0">
              <div>
                <div style="color:#fff;font-weight:500">Updates</div>
                <div class="muted" style="font-size:12px">
                  {#if updateInfo?.error}
                    {updateInfo.error}
                  {:else if updateInfo}
                    Current: {updateInfo.current_version} · Latest: {updateInfo.latest_version} {updateInfo.update_available ? "— update available" : "— up to date"}
                  {:else}
                    Check for new DCP releases and verify integrity.
                  {/if}
                </div>
              </div>
              <div class="row">
                <button class="btn" disabled={updateBusy} onclick={checkUpdate}>{updateBusy ? "Checking..." : "Check Update"}</button>
                {#if updateInfo?.asset && updateInfo?.update_available}
                  <button class="btn-primary" disabled={updateBusy} onclick={downloadUpdate}>Install Update</button>
                {/if}
              </div>
            </div>
            {#if notice}<div class="mono muted" style="margin-top:8px">{notice}</div>{/if}
          </section>
        {/if}
      </div>
    </div>
  </div>
</div>

<!-- Concept C — Compact Dialogs -->
{#if dialog === "copy"}
  <div class="modal-backdrop" onclick={() => (dialog = null)} role="presentation">
    <div class="modal-card" style="width:min(520px,100%)" onclick={(e) => e.stopPropagation()} role="dialog" tabindex="-1">
      <div class="modal-head">
        <div class="modal-title">
          <img src="/logo.png" alt="DCP" style="width:22px;height:22px" />
          <div>
            <h3>Connect AI Client</h3>
            <div class="modal-sub mono">{activeEpLabel}</div>
          </div>
        </div>
        <button class="icon-btn" onclick={() => (dialog = null)} aria-label="Close">✕</button>
      </div>

      <div class="modal-block">
        <div class="row" style="justify-content:space-between">
          <div>
            <div style="color:#fff;font-weight:500">Gemini Web (OAuth)</div>
            <div class="muted" style="font-size:11px">Paste endpoint only — authorize with your dcp- key</div>
          </div>
          <button class="btn" onclick={() => copy(activeFullUrl, "c-gw")}>{copied === "c-gw" ? "Copied" : "Copy"}</button>
        </div>
        <pre class="audit-pre" style="padding:7px 10px">{activeFullUrl}</pre>
      </div>

      <div class="modal-block">
        <div class="row" style="justify-content:space-between">
          <div>
            <div style="color:#fff;font-weight:500">Claude / ChatGPT (URL + API key)</div>
            <div class="muted" style="font-size:11px">{newKey ? "Auto-filled with your newly created key" : "Replace dcp-YOUR_KEY with your saved key"}</div>
          </div>
          <button class="btn" onclick={() => copy(`${activeFullUrl}?access_token=${newKey || "dcp-YOUR_KEY"}`, "c-cl")}>{copied === "c-cl" ? "Copied" : "Copy"}</button>
        </div>
        <pre class="audit-pre" style="padding:7px 10px">{activeFullUrl}?access_token={newKey || "dcp-YOUR_KEY"}</pre>
      </div>

      <div class="modal-block">
        <div class="row" style="justify-content:space-between">
          <div>
            <div style="color:#fff;font-weight:500">Gemini CLI / Bearer JSON</div>
            <div class="muted" style="font-size:11px">For ~/.gemini/settings.json or header-capable clients</div>
          </div>
          <button
            class="btn"
            onclick={() =>
              copy(
                JSON.stringify(
                  {
                    mcpServers: {
                      dcp: {
                        httpUrl: activeFullUrl,
                        headers: { Authorization: `Bearer ${newKey || "dcp-YOUR_KEY"}` },
                      },
                    },
                  },
                  null,
                  2
                ),
                "c-cli"
              )
            }
          >{copied === "c-cli" ? "Copied" : "Copy JSON"}</button>
        </div>
      </div>

      <div class="row" style="justify-content:space-between">
        <button class="btn" onclick={() => { keyScope = selectedEp === "global" ? "*" : `d/${selectedEp}`; dialog = "key"; }}>+ Create Key for This Route</button>
        <button class="btn-primary" onclick={() => (dialog = null)}>Done</button>
      </div>
    </div>
  </div>
{/if}

{#if dialog === "route"}
  <div class="modal-backdrop" onclick={() => (dialog = null)} role="presentation">
    <div class="modal-card" onclick={(e) => e.stopPropagation()} role="dialog" tabindex="-1">
      <div class="modal-head">
        <div class="modal-title"><h3>Add Repo Route</h3></div>
        <button class="icon-btn" onclick={() => (dialog = null)} aria-label="Close">✕</button>
      </div>
      <form class="modal-block" onsubmit={addRoute}>
        <input placeholder="slug (e.g. myapp)" bind:value={slug} />
        <input placeholder="folder path (e.g. D:\Project\MyApp)" bind:value={routePath} />
        <label class="check-label"><input type="checkbox" bind:checked={readOnly} /> read-only</label>
        <button class="btn-primary" type="submit">Add /dcp/d/:slug</button>
      </form>
    </div>
  </div>
{/if}

{#if dialog === "key"}
  <div class="modal-backdrop" onclick={() => (dialog = null)} role="presentation">
    <div class="modal-card" onclick={(e) => e.stopPropagation()} role="dialog" tabindex="-1">
      <div class="modal-head">
        <div class="modal-title"><h3>Create API Key</h3></div>
        <button class="icon-btn" onclick={() => (dialog = null)} aria-label="Close">✕</button>
      </div>
      <form class="modal-block" onsubmit={createKey}>
        <input placeholder="label" bind:value={keyLabel} />
        <input placeholder="scope (* or d/slug)" bind:value={keyScope} />
        <select bind:value={keyTtl}>
          <option value="never">never</option>
          <option value="10m">10m</option>
          <option value="24h">24h</option>
          <option value="30d">30d</option>
        </select>
        <button class="btn-primary" type="submit">Generate dcp- Key</button>
      </form>
      {#if newKey}
        <div class="reveal">
          <span class="mono" style="word-break:break-all">{newKey}</span>
          <button class="btn" onclick={() => copy(newKey, "nkey")}>{copied === "nkey" ? "Copied" : "Copy"}</button>
        </div>
      {/if}
    </div>
  </div>
{/if}
