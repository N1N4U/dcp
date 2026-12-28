<script>
  import { onMount } from "svelte";
  import Select from "./Select.svelte";

  const ADMIN_TOKEN =
    document.querySelector('meta[name="dcp-admin-token"]')?.getAttribute("content") ?? "";

  function apiFetch(url, options = {}) {
    const headers = { ...(options.headers ?? {}) };
    if (ADMIN_TOKEN) headers["x-dcp-admin"] = ADMIN_TOKEN;
    return fetch(url, { ...options, headers });
  }

  // Exact tunnel order: Local -> ngrok -> trycloudflare -> Cloudflared
  const FLOWS = [
    { id: "local", short: "Local", label: "Local / LAN", badge: "Offline", desc: "Direct localhost or LAN access.", dep: null },
    { id: "ngrok", short: "ngrok", label: "ngrok", badge: "Static optional", desc: "Reserved static domain; token encrypted in vault.enc.", dep: "ngrok" },
    { id: "cloudflare-quick", short: "trycf", label: "trycloudflare", badge: "Temp HTTPS", desc: "Free temporary HTTPS URL; no account required.", dep: "cloudflared" },
    { id: "cloudflare-named", short: "Cloudflared", label: "Cloudflared", badge: "Permanent", desc: "Permanent custom domain; auto-retry every 5s.", dep: "cloudflared" },
  ];

  let activeTab = $state("endpoints");
  let sidebarOpen = $state(true);
  let dialog = $state(null); // null | "copy" | "key" | "revoke" | "uninstall"
  let revokeTarget = $state(null);
  let selectedKeyId = $state("");
  let keySecrets = $state({}); // id -> plaintext key created in this session
  let toast = $state("");
  let toastTimer = null;

  function showToast(msg) {
    toast = msg;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => (toast = ""), 2600);
  }
  let flowing = $state(false);
  let flowTimer = null;
  let tunnelBusy = $state(false);

  // Update progress overlay
  let updating = $state(false);
  let updatePct = $state(0);
  let updateStage = $state("");
  let updateErr = $state("");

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
  let keys = $state([]);
  let oauthClients = $state([]);
  let audit = $state([]);
  let liveLogs = $state([]);
  let deps = $state([]);
  let newKey = $state("");
  let notice = $state("");
  let copied = $state("");
  let updateInfo = $state(null);
  let updateBusy = $state(false);
  let installMsg = $state("");
  let expandedAudit = $state({});
  let logMsg = $state("");
  let editAdminPort = $state(5555);
  let editMcpPort = $state(55555);
  let portsInitialized = false;
  let restoreInput = $state(null);

  function toggleAudit(key) {
    expandedAudit = { ...expandedAudit, [key]: !expandedAudit[key] };
  }

  let selectedMode = $state("local");
  let publicUrl = $state("");
  let cfToken = $state("");
  let ngrokDomain = $state("");
  let ngrokToken = $state("");

  let keyLabel = $state("");
  let keyScope = $state("*");
  let keyTtl = $state("never");
  let keyErr = $state("");

  let activeFlow = $derived(FLOWS.find((f) => f.id === selectedMode) ?? FLOWS[0]);
  let depForActive = $derived(activeFlow.dep ? deps.find((d) => d.name === activeFlow.dep) : null);
  let baseUrl = $derived(
    status?.tunnel.public_url ?? `http://127.0.0.1:${status?.mcp_port ?? 55555}/dcp`
  );
  let displayHost = $derived(baseUrl.replace(/^https?:\/\//, ""));
  let tunnelShortLabel = $derived(
    FLOWS.find((f) => f.id === status?.tunnel.mode)?.label ?? (status?.tunnel.mode ?? "local")
  );
  let connectedClient = $derived.by(() => {
    const sessions = status?.sessions ?? [];
    if (!sessions.length) return "None";
    const latest = sessions[sessions.length - 1];
    return latest?.client_name || latest?.actor || "Connected";
  });
  let activeKeySecret = $derived(
    (selectedKeyId && keySecrets[selectedKeyId]) || newKey || "dcp-YOUR_KEY"
  );

  function fmtActor(actor) {
    if (!actor) return "unknown";
    if (actor.startsWith("oauth:")) return "OAuth Client";
    if (actor.startsWith("key:")) return actor.slice(4);
    return actor;
  }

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
      const [s, t, k, o, a] = await Promise.all([
        apiFetch("/api/status").then((res) => res.json()),
        apiFetch("/api/tunnel").then((res) => res.json()),
        apiFetch("/api/keys").then((res) => res.json()),
        apiFetch("/api/oauth/clients").then((res) => res.json()).catch(() => []),
        apiFetch("/api/audit").then((res) => res.json()),
      ]);
      status = s;
      tunnelInfo = t;
      keys = k;
      if (Array.isArray(k) && k.length && !selectedKeyId) {
        selectedKeyId = k[k.length - 1].id;
      }
      oauthClients = Array.isArray(o) ? o : [];
      audit = a;
      if (!portsInitialized && s?.admin_port) {
        editAdminPort = s.admin_port;
        editMcpPort = s.mcp_port;
        portsInitialized = true;
      }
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
    updating = true;
    updateErr = "";
    updatePct = 15;
    updateStage = "Checking release manifest...";
    const tick = setInterval(() => {
      if (updatePct < 82) {
        updatePct += 7;
        if (updatePct > 35 && updatePct <= 68) updateStage = "Downloading update package...";
        else if (updatePct > 68) updateStage = "Verifying SHA-256 checksum...";
      }
    }, 350);

    try {
      const res = await apiFetch("/api/update/download", { method: "POST" }).then((r) => r.json());
      clearInterval(tick);
      if (res.ok) {
        updatePct = 100;
        updateStage = res.launched
          ? "Launching installer — DCP will reopen shortly..."
          : `Downloaded & verified (${res.path}).`;
        notice = res.ok ? `Update ready: ${res.version}` : "";
      } else {
        updateErr = res.error || "Update failed.";
        updateStage = "Update failed";
      }
    } catch (e) {
      clearInterval(tick);
      updateErr = e?.message || "Network error during update.";
      updateStage = "Update failed";
    }
  }

  async function clearLogs(mode) {
    logMsg = "Clearing...";
    try {
      const res = await apiFetch("/api/audit/clear", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode }),
      }).then((r) => r.json());
      logMsg = res.ok ? `Cleared ${res.removed} log entr${res.removed === 1 ? "y" : "ies"}.` : res.error;
      await refresh();
    } catch {
      logMsg = "Failed to clear logs.";
    }
    setTimeout(() => (logMsg = ""), 3500);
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

  async function stopTunnel() {
    tunnelBusy = true;
    showToast("Stopping tunnel...");
    try {
      await apiFetch("/api/tunnel/stop", { method: "POST" });
      await refresh();
      showToast("Tunnel stopped");
    } finally {
      tunnelBusy = false;
    }
  }

  async function restartTunnel() {
    tunnelBusy = true;
    showToast("Restarting tunnel...");
    try {
      await apiFetch("/api/tunnel/restart", { method: "POST" });
      await refresh();
      showToast("Tunnel restarted");
    } finally {
      tunnelBusy = false;
    }
  }

  async function createKey(e) {
    e.preventDefault();
    const label = keyLabel.trim();
    if (!label) {
      keyErr = "Enter a key name.";
      return;
    }
    if (keys.some((k) => (k.label ?? "").toLowerCase() === label.toLowerCase())) {
      keyErr = `A key named "${label}" already exists.`;
      return;
    }
    keyErr = "";
    const res = await apiFetch("/api/keys", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ label, scope: keyScope.trim(), ttl: keyTtl }),
    }).then((r) => r.json());
    if (res.key) {
      newKey = res.key;
      keyLabel = "";
      const kid = res.meta?.id ?? res.id;
      if (kid) {
        keySecrets = { ...keySecrets, [kid]: res.key };
        selectedKeyId = kid;
      }
      showToast("API key created");
    }
    await refresh();
  }

  function promptRevoke(k) {
    revokeTarget = k;
    dialog = "revoke";
  }

  async function confirmRevoke() {
    if (!revokeTarget) return;
    const id = revokeTarget.id;
    const label = revokeTarget.label;
    dialog = null;
    revokeTarget = null;
    await apiFetch(`/api/keys/${encodeURIComponent(id)}`, { method: "DELETE" });
    showToast(`Revoked key "${label}"`);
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

  async function exportBackup() {
    try {
      const data = await apiFetch("/api/backup/export").then((r) => r.json());
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `dcp-backup-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      showToast("Encrypted backup exported");
    } catch {
      showToast("Backup export failed");
    }
  }

  async function restoreBackup(e) {
    const file = e.target?.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const json = JSON.parse(text);
      const res = await apiFetch("/api/backup/restore", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(json),
      }).then((r) => r.json());
      showToast(res.ok ? "Backup restored — restart DCP" : res.error);
    } catch {
      showToast("Invalid backup file");
    }
    e.target.value = "";
  }

  async function runUninstall() {
    dialog = null;
    showToast("Launching uninstaller...");
    try {
      const res = await apiFetch("/api/app/uninstall", { method: "POST" }).then((r) => r.json());
      if (!res.ok) showToast(res.error || "Uninstall unavailable");
    } catch {
      showToast("Failed to launch uninstaller");
    }
  }

  async function savePorts() {
    await updateConfig({
      admin_port: Number(editAdminPort),
      mcp_port: Number(editMcpPort),
    });
    showToast("Ports saved — restart DCP to apply");
  }

  function copy(text, tag) {
    navigator.clipboard?.writeText(text);
    copied = tag;
    showToast("Copied to clipboard");
    setTimeout(() => (copied = ""), 1400);
  }

  async function pasteNgrokToken() {
    try {
      const txt = await navigator.clipboard?.readText();
      if (txt) {
        ngrokToken = txt.trim();
        showToast("Pasted ngrok token");
      }
    } catch {
      showToast("Press Ctrl+V to paste");
    }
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
      if (typeof ev.data === "string") {
        const line = `[${new Date().toLocaleTimeString()}] ${ev.data}`;
        liveLogs = [line, ...liveLogs].slice(0, 200);
        if (ev.data.startsWith("tool:") || ev.data.startsWith("mcp_init:")) {
          triggerFlow();
        }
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

<div class="workbench-single {sidebarOpen ? '' : 'collapsed'}">
  {#if toast}
    <div class="toast-top">{toast}</div>
  {/if}
  <!-- Single Merged Collapsible Sidebar -->
  <aside class="sidebar">
    <div class="sb-head">
      <button
        class="sb-brand"
        title={sidebarOpen ? "Overview" : "Expand sidebar"}
        onclick={() => (sidebarOpen ? (activeTab = "endpoints") : (sidebarOpen = true))}
      >
        <img src="/logo.png" alt="DCP" class="sb-logo" />
        {#if sidebarOpen}
          <div class="sb-brand-text">
            <div class="brand-title">DCP</div>
            <div class="brand-sub">Device Control Protocol</div>
          </div>
        {/if}
      </button>
      {#if sidebarOpen}
        <button
          class="sb-toggle"
          title="Collapse sidebar"
          onclick={() => (sidebarOpen = false)}
        >
          <svg class="ic" viewBox="0 0 24 24">
            <polyline points="15 18 9 12 15 6" />
          </svg>
        </button>
      {/if}
    </div>

    {#if sidebarOpen}
      <div class="sb-endpoint">
        <div class="pane-label">Endpoint</div>
        <button
          class="ep-item {activeTab === 'endpoints' ? 'active' : ''}"
          title="Connect AI Client"
          onclick={() => (dialog = "copy")}
        >
          <span class="ep-dot {status?.tunnel.connected ? 'live' : ''}"></span>
          <span class="ep-text">{displayHost}</span>
        </button>
        <div class="sb-tunnel-actions">
          <button
            class="btn sb-act-btn"
            disabled={tunnelBusy}
            onclick={() => (status?.tunnel.connected ? stopTunnel() : restartTunnel())}
          >
            {status?.tunnel.connected ? "Stop" : "Start"}
          </button>
          <button class="btn sb-act-btn" disabled={tunnelBusy} onclick={restartTunnel}>
            Restart
          </button>
        </div>
      </div>
    {/if}

    <nav class="sb-nav">
      <button class="sb-nav-btn {activeTab === 'endpoints' ? 'active' : ''}" title="Endpoints" onclick={() => (activeTab = "endpoints")}>
        <svg class="ic" viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="6" rx="1" /><rect x="3" y="14" width="18" height="6" rx="1" /><circle cx="7" cy="7" r="1" /><circle cx="7" cy="17" r="1" /></svg>
        {#if sidebarOpen}<span>Overview</span>{/if}
      </button>
      <button class="sb-nav-btn {activeTab === 'tunnels' ? 'active' : ''}" title="Tunnels" onclick={() => (activeTab = "tunnels")}>
        <svg class="ic" viewBox="0 0 24 24"><circle cx="12" cy="5" r="2.5" /><circle cx="5" cy="19" r="2.5" /><circle cx="19" cy="19" r="2.5" /><path d="M12 7.5V12m0 0L6.5 17M12 12l5.5 5" /></svg>
        {#if sidebarOpen}<span>Tunnels</span>{/if}
      </button>
      <button class="sb-nav-btn {activeTab === 'keys' ? 'active' : ''}" title="API Keys" onclick={() => (activeTab = "keys")}>
        <svg class="ic" viewBox="0 0 24 24"><circle cx="8" cy="15" r="4" /><path d="M10.8 12.2L20 3M17 6l3 3" /></svg>
        {#if sidebarOpen}<span>API Keys</span>{/if}
      </button>
      <button class="sb-nav-btn {activeTab === 'audit' ? 'active' : ''}" title="Audit Log" onclick={() => (activeTab = "audit")}>
        <svg class="ic" viewBox="0 0 24 24"><polyline points="4 17 10 11 4 5" /><line x1="12" y1="19" x2="20" y2="19" /></svg>
        {#if sidebarOpen}<span>Audit Log</span>{/if}
      </button>
      <button class="sb-nav-btn {activeTab === 'logs' ? 'active' : ''}" title="Live Logs" onclick={() => (activeTab = "logs")}>
        <svg class="ic" viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" /><polyline points="14 2 14 8 20 8" /><line x1="8" y1="13" x2="16" y2="13" /><line x1="8" y1="17" x2="13" y2="17" /></svg>
        {#if sidebarOpen}<span>Live Logs</span>{/if}
      </button>
    </nav>

    <div class="sb-foot">
      <button
        class="sb-nav-btn update-nav {activeTab === 'updates' ? 'active' : ''} {updateInfo?.update_available ? 'has-update' : ''}"
        title="Updates"
        onclick={() => (activeTab = "updates")}
      >
        <svg class="ic" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" /><polyline points="7 10 12 15 17 10" /><line x1="12" y1="15" x2="12" y2="3" /></svg>
        {#if sidebarOpen}
          <span>{updateInfo?.update_available ? "Update Ready" : "Updates"}</span>
        {/if}
        {#if updateInfo?.update_available}<span class="upd-dot"></span>{/if}
      </button>

      <button class="sb-nav-btn {activeTab === 'settings' ? 'active' : ''}" title="Settings" onclick={() => (activeTab = "settings")}>
        <svg class="ic" viewBox="0 0 24 24"><circle cx="12" cy="12" r="3" /><path d="M19.4 15a1.6 1.6 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.6 1.6 0 0 0-1.8-.3 1.6 1.6 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.6 1.6 0 0 0-1-1.5 1.6 1.6 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.6 1.6 0 0 0 .3-1.8 1.6 1.6 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.6 1.6 0 0 0 1.5-1 1.6 1.6 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.6 1.6 0 0 0 1.8.3h.1a1.6 1.6 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.6 1.6 0 0 0 1 1.5 1.6 1.6 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.6 1.6 0 0 0-.3 1.8v.1a1.6 1.6 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.6 1.6 0 0 0-1.5 1z" /></svg>
        {#if sidebarOpen}<span>Settings</span>{/if}
      </button>

      {#if sidebarOpen}
        <button
          class="status-rect {status?.tunnel.connected ? '' : 'warn'}"
          title="Go to Overview"
          onclick={() => (activeTab = "endpoints")}
        >
          <span class="s-dot"></span>
          <span>
            {status ? (status.tunnel.connected ? "Connected" : "Reconnecting") : "Offline"}
            · {tunnelShortLabel}
          </span>
        </button>
      {/if}
    </div>
  </aside>

  <!-- Main Stage -->
  <div class="stage-col">
    <header class="stage-bar">
      <div class="crumb">
        <span class="crumb-dim">{activeTab}</span>
        <span class="crumb-sep">/</span>
        <span class="crumb-cur">{activeTab === "endpoints" ? displayHost : activeTab}</span>
      </div>
      <div class="row">
        {#if activeTab === "endpoints"}
          <button class="btn-primary" onclick={() => (dialog = "copy")}>Copy URL</button>
        {:else if activeTab === "keys"}
          <button class="btn-primary" onclick={() => { newKey = ""; dialog = "key"; }}>+ New Key</button>
        {:else if activeTab === "tunnels"}
          <button class="btn" onclick={checkDeps}>Check CLI</button>
        {:else if activeTab === "audit"}
          <button class="btn" onclick={refresh}>Refresh</button>
        {/if}
      </div>
    </header>

    <div class="stage-scroll">
      <div class="stage-inner">
        {#if activeTab === "endpoints"}
          <!-- Architecture Pipeline -->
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
                  <div class="pipe-node-sub">{connectedClient !== "None" ? connectedClient : "Gemini / Claude / CLI"}</div>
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

          <!-- 4-Cell Metric Strip (Uptime, RAM, CPU .00%, Connected Client) -->
          <section class="metric-strip">
            <div class="metric-cell">
              <div class="metric-k">Tunnel / App Uptime</div>
              <div class="metric-v" style="color:{status?.tunnel.connected ? '#fff' : 'var(--err)'}">
                {status?.tunnel.connected ? fmtUptime(status?.uptime_secs) : "Stopped"}
              </div>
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
              <div class="metric-k">Client</div>
              <div class="metric-v" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">{connectedClient}</div>
            </div>
          </section>

          <!-- Recent MCP Tool Calls -->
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
                        <div class="row" style="gap:14px;font-size:11px">
                          <span class="muted">Caller: <span class="mono" style="color:#fff">{fmtActor(entry.actor)}</span></span>
                        </div>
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
                <input class="grow" placeholder="Permanent URL (e.g. https://pc.example.com)" bind:value={publicUrl} />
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
                  autocomplete="off"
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
                <thead><tr><th>Name</th><th>Scope</th><th></th></tr></thead>
                <tbody>
                  {#each keys as k}
                    <tr>
                      <td style="color:#fff;font-weight:500">{k.label}</td>
                      <td class="mono muted">{k.scope}</td>
                      <td style="text-align:right">
                        <button class="btn-danger" onclick={() => promptRevoke(k)}>Revoke</button>
                      </td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            {/if}
          </section>

          <section class="table-card">
            <div class="table-head"><h2>Connected OAuth Clients</h2></div>
            {#if !oauthClients.length}
              <div class="muted" style="padding:18px">No OAuth clients connected yet.</div>
            {:else}
              <table>
                <thead><tr><th>Client</th><th>Redirect</th></tr></thead>
                <tbody>
                  {#each oauthClients as c}
                    <tr>
                      <td style="color:#fff;font-weight:500">{c.client_name ?? "OAuth Client"}</td>
                      <td class="mono muted">{(c.redirect_uris ?? []).join(", ") || "—"}</td>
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
              <span class="muted" style="font-size:12px">Click any row to inspect caller, request &amp; output</span>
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
                        <div class="row" style="gap:14px;font-size:11px">
                          <span class="muted">Caller: <span class="mono" style="color:#fff">{fmtActor(entry.actor)}</span></span>
                        </div>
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
                        {/if}
                      </div>
                    {/if}
                  </div>
                {/each}
              </div>
            {/if}
          </section>

        {:else if activeTab === "logs"}
          <section class="card">
            <div class="row" style="justify-content:space-between;margin-bottom:12px">
              <div class="card-label" style="margin:0">Live Event Stream</div>
              <button class="btn" onclick={() => (liveLogs = [])}>Clear View</button>
            </div>
            <pre class="audit-pre" style="min-height:360px;max-height:540px;overflow-y:auto;line-height:1.6">{liveLogs.length ? liveLogs.join("\n") : "Waiting for live events (tool calls, tunnel reconnects, config updates)..."}</pre>
          </section>

        {:else if activeTab === "updates"}
          <section class="card">
            <div class="card-label">Updates</div>
            <div class="row" style="justify-content:space-between;padding:12px 0;border-bottom:1px solid var(--line)">
              <div>
                <div style="color:#fff;font-weight:500">Current Version</div>
                <div class="mono muted" style="font-size:13px">{updateInfo?.current_version ?? "Checking..."}</div>
              </div>
              <span class={updateInfo?.update_available ? "pill-warn" : "pill-ok"}>
                {updateInfo?.update_available ? "Update available" : "Up to date"}
              </span>
            </div>
            <div class="row" style="justify-content:space-between;padding:12px 0;border-bottom:1px solid var(--line)">
              <div>
                <div style="color:#fff;font-weight:500">Latest Release</div>
                <div class="mono muted" style="font-size:13px">{updateInfo?.latest_version ?? "—"}</div>
              </div>
              <div class="row">
                <button class="btn" disabled={updateBusy} onclick={checkUpdate}>{updateBusy ? "Checking..." : "Check Update"}</button>
                {#if updateInfo?.asset && updateInfo?.update_available}
                  <button class="btn-primary" disabled={updateBusy} onclick={downloadUpdate}>Install Update</button>
                {/if}
              </div>
            </div>
            {#if updateInfo?.notes}
              <div style="margin-top:12px">
                <div class="audit-meta-label">Changelog</div>
                <pre class="audit-pre" style="white-space:pre-wrap;line-height:1.5">{updateInfo.notes}</pre>
              </div>
            {/if}
            {#if updateInfo?.error}
              <div class="mono muted" style="margin-top:10px;color:var(--err)">{updateInfo.error}</div>
            {/if}
            <div class="muted" style="font-size:12px;margin-top:12px">
              Updates download from GitHub Releases, verify SHA-256, preserve your tunnel settings, and reopen DCP automatically.
            </div>
          </section>

        {:else if activeTab === "settings"}
          <div style="display:flex;justify-content:center;margin-bottom:4px">
            <span class="pill-tag mono">DCP {status?.version ?? "0.1.0"}</span>
          </div>
          <section class="card">
            <div class="card-label">Startup &amp; Power</div>
            <div class="row" style="justify-content:space-between;padding:10px 0;border-bottom:1px solid var(--line)">
              <div>
                <div style="color:#fff;font-weight:500">Start DCP on Windows login</div>
                <div class="muted" style="font-size:12px">Runs the background daemon automatically when you sign in.</div>
              </div>
              <button class="btn" onclick={() => updateConfig({ start_on_login: !(status?.start_on_login ?? true) })}>
                {status?.start_on_login === false ? "Disabled" : "Enabled"}
              </button>
            </div>
            <div class="row" style="justify-content:space-between;padding:10px 0;border-bottom:1px solid var(--line)">
              <div>
                <div style="color:#fff;font-weight:500">Open DCP window on Windows login</div>
                <div class="muted" style="font-size:12px">Launches the dashboard window automatically at sign-in.</div>
              </div>
              <button class="btn" onclick={() => updateConfig({ open_ui_on_login: !status?.open_ui_on_login })}>
                {status?.open_ui_on_login ? "Enabled" : "Disabled"}
              </button>
            </div>
            <div class="row" style="justify-content:space-between;padding:10px 0">
              <div>
                <div style="color:#fff;font-weight:500">Keep Awake (prevent sleep)</div>
                <div class="muted" style="font-size:12px">Resist OS sleep while DCP is running.</div>
              </div>
              <button class="btn" onclick={() => updateConfig({ keep_awake: !status?.keep_awake })}>
                {status?.keep_awake ? "Enabled" : "Disabled"}
              </button>
            </div>
          </section>

          <section class="card">
            <div class="card-label">Network &amp; Ports</div>
            <div class="row" style="justify-content:space-between;padding:10px 0;border-bottom:1px solid var(--line)">
              <div>
                <div style="color:#fff;font-weight:500">Admin UI &amp; MCP Ports</div>
                <div class="muted" style="font-size:12px">Restart DCP after changing ports to apply.</div>
              </div>
              <div class="row">
                <input type="number" style="width:92px" bind:value={editAdminPort} placeholder="Admin" />
                <input type="number" style="width:92px" bind:value={editMcpPort} placeholder="MCP" />
                <button class="btn-primary" onclick={savePorts}>Save</button>
              </div>
            </div>
            <div class="row" style="justify-content:space-between;padding:10px 0">
              <div>
                <div style="color:#fff;font-weight:500">Expose UI on MCP Port</div>
                <div class="muted" style="font-size:12px">Serve this dashboard under /ui on :{status?.mcp_port ?? 55555}.</div>
              </div>
              <button class="btn" onclick={() => updateConfig({ expose_ui: !status?.expose_ui })}>
                {status?.expose_ui ? "Enabled" : "Disabled"}
              </button>
            </div>
          </section>

          <section class="card">
            <div class="card-label">Logs &amp; Encrypted Backup</div>
            <div class="row" style="justify-content:space-between;padding:10px 0;border-bottom:1px solid var(--line)">
              <div>
                <div style="color:#fff;font-weight:500">Audit Log Retention</div>
                <div class="muted" style="font-size:12px">Automatically prune older entries from audit.jsonl.</div>
              </div>
              <Select
                value={String(status?.audit_retention_days ?? 0)}
                options={[
                  { value: "0", label: "Keep forever" },
                  { value: "7", label: "Last 7 days" },
                  { value: "30", label: "Last 30 days" },
                ]}
                onchange={(v) => updateConfig({ audit_retention_days: Number(v) })}
              />
            </div>
            <div class="row" style="justify-content:space-between;padding:10px 0;border-bottom:1px solid var(--line)">
              <div>
                <div style="color:#fff;font-weight:500">Audit Logs</div>
                <div class="muted" style="font-size:12px">
                  {logMsg || "Persisted on disk in audit.jsonl. Free up space anytime."}
                </div>
              </div>
              <div class="row">
                <button class="btn" onclick={() => clearLogs("7d")}>Clear Last 7 Days</button>
                <button class="btn-danger" onclick={() => clearLogs("all")}>Clear All</button>
              </div>
            </div>
            <div class="row" style="justify-content:space-between;padding:10px 0">
              <div>
                <div style="color:#fff;font-weight:500">Backup &amp; Restore</div>
                <div class="muted" style="font-size:12px">Exports AES-256-GCM encrypted vault.enc + config.toml (safe for OneDrive/Drive/private repo).</div>
              </div>
              <div class="row">
                <button class="btn" onclick={exportBackup}>Export</button>
                <button class="btn" onclick={() => restoreInput?.click()}>Restore</button>
                <input type="file" accept=".json" style="display:none" bind:this={restoreInput} onchange={restoreBackup} />
              </div>
            </div>
            {#if notice}<div class="mono muted" style="margin-top:8px">{notice}</div>{/if}
          </section>

          <section class="card">
            <div class="card-label" style="color:var(--err)">Danger Zone</div>
            <div class="row" style="justify-content:space-between;padding:8px 0">
              <div>
                <div style="color:#fff;font-weight:500">Uninstall DCP</div>
                <div class="muted" style="font-size:12px">Stops DCP and opens the Windows uninstaller (choose whether to keep or delete data).</div>
              </div>
              <button class="btn-danger" onclick={() => (dialog = "uninstall")}>Uninstall</button>
            </div>
          </section>
        {/if}
      </div>
    </div>
  </div>
</div>

<!-- Blurred Update Progress Modal -->
{#if updating}
  <div class="modal-backdrop update-blur" role="presentation">
    <div class="modal-card" style="width:min(420px,100%);text-align:center" role="dialog" tabindex="-1">
      <div style="display:flex;flex-direction:column;align-items:center;gap:14px;padding:8px 0">
        <img src="/logo.png" alt="DCP" style="width:36px;height:36px" />
        <div>
          <h3 style="margin:0;color:#fff">Updating DCP</h3>
          <div class="muted" style="font-size:13px;margin-top:4px">{updateStage}</div>
        </div>
        <div class="progress-track">
          <div class="progress-fill {updateErr ? 'err' : ''}" style="width:{updatePct}%"></div>
        </div>
        <div class="mono muted" style="font-size:12px">{updateErr ? updateErr : `${updatePct}%`}</div>
        {#if updateErr || updatePct === 100}
          <button class="btn" onclick={() => (updating = false)}>Close</button>
        {/if}
      </div>
    </div>
  </div>
{/if}

{#if dialog === "copy"}
  <div class="modal-backdrop" onclick={() => (dialog = null)} role="presentation">
    <div class="modal-card" style="width:min(520px,100%)" onclick={(e) => e.stopPropagation()} role="dialog" tabindex="-1">
      <div class="modal-head">
        <div class="modal-title">
          <img src="/logo.png" alt="DCP" style="width:22px;height:22px" />
          <div>
            <h3>Connect AI Client</h3>
            <div class="modal-sub mono">{displayHost}</div>
          </div>
        </div>
        <button class="icon-btn" onclick={() => (dialog = null)} aria-label="Close">✕</button>
      </div>

      <div class="modal-block">
        <div class="row" style="justify-content:space-between">
          <div>
            <div style="color:#fff;font-weight:500">Web AI (Gemini / Claude / ChatGPT)</div>
            <div class="muted" style="font-size:11px">Paste endpoint only — authorize with your dcp- key</div>
          </div>
          <button class="btn" onclick={() => copy(baseUrl, "c-gw")}>{copied === "c-gw" ? "Copied" : "Copy"}</button>
        </div>
        <pre class="audit-pre" style="padding:7px 10px">{baseUrl}</pre>
      </div>

      <div class="modal-block">
        <div class="row" style="justify-content:space-between">
          <div>
            <div style="color:#fff;font-weight:500">CLI / IDE (Bearer JSON)</div>
            <div class="muted" style="font-size:11px">For Gemini CLI, Cursor, Windsurf, VS Code, Claude Code</div>
          </div>
          <button
            class="btn"
            onclick={() =>
              copy(
                JSON.stringify(
                  {
                    mcpServers: {
                      dcp: {
                        httpUrl: baseUrl,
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
        <button class="btn" onclick={() => { keyScope = "*"; dialog = "key"; }}>+ Create API Key</button>
        <button class="btn-primary" onclick={() => (dialog = null)}>Done</button>
      </div>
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
        <input placeholder="Key name (e.g. my-client)" bind:value={keyLabel} />
        {#if keyErr}<div style="color:var(--err);font-size:12px">{keyErr}</div>{/if}
        <input placeholder="scope (*)" bind:value={keyScope} />
        <Select
          bind:value={keyTtl}
          options={[
            { value: "never", label: "Never expires" },
            { value: "10m", label: "10 minutes" },
            { value: "24h", label: "24 hours" },
            { value: "30d", label: "30 days" },
          ]}
        />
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

{#if dialog === "revoke" && revokeTarget}
  <div class="modal-backdrop" onclick={() => (dialog = null)} role="presentation">
    <div class="modal-card" style="width:min(400px,100%)" onclick={(e) => e.stopPropagation()} role="dialog" tabindex="-1">
      <div class="modal-head">
        <div class="modal-title"><h3>Revoke API Key?</h3></div>
        <button class="icon-btn" onclick={() => (dialog = null)} aria-label="Close">✕</button>
      </div>
      <div class="muted" style="font-size:13px">
        Any AI client using <strong style="color:#fff">{revokeTarget.label}</strong> will immediately lose access. This cannot be undone.
      </div>
      <div class="row" style="justify-content:flex-end;margin-top:6px">
        <button class="btn" onclick={() => (dialog = null)}>Cancel</button>
        <button class="btn-danger" onclick={confirmRevoke}>Revoke Key</button>
      </div>
    </div>
  </div>
{/if}

{#if dialog === "uninstall"}
  <div class="modal-backdrop" onclick={() => (dialog = null)} role="presentation">
    <div class="modal-card" style="width:min(420px,100%)" onclick={(e) => e.stopPropagation()} role="dialog" tabindex="-1">
      <div class="modal-head">
        <div class="modal-title"><h3>Uninstall DCP?</h3></div>
        <button class="icon-btn" onclick={() => (dialog = null)} aria-label="Close">✕</button>
      </div>
      <div class="muted" style="font-size:13px">
        This will close DCP and launch the uninstaller. You can choose whether to keep your data, delete everything, or remove cloudflared / ngrok.
      </div>
      <div class="row" style="justify-content:flex-end;margin-top:6px">
        <button class="btn" onclick={() => (dialog = null)}>Cancel</button>
        <button class="btn-danger" onclick={runUninstall}>Uninstall</button>
      </div>
    </div>
  </div>
{/if}
