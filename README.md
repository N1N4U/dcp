<p align="center">
  <img src="desktop/icons/icon.png" width="76" alt="DCP logo" />
</p>

<h1 align="center">DCP</h1>

<p align="center">
  <strong>Device Control Protocol</strong> — connect Gemini, Claude, or ChatGPT to your PC or server from anywhere.
</p>

<p align="center">
  <a href="https://github.com/N1N4U/dcp/releases">Download</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="docs/ENDPOINTS.md">Endpoints</a> ·
  <a href="#license">License</a>
</p>

<!-- Drop a hero screenshot at docs/images/dashboard.png to show it here -->
<!-- <p align="center"><img src="docs/images/dashboard.png" width="100%" alt="DCP Dashboard" /></p> -->

---

DCP runs quietly in the background on your Windows PC, Linux host, or VPS and gives AI assistants one secure link to read files, run commands, manage projects, and control your device.

## What it does

- **One link for your AI** — connect `https://your-domain/dcp` once to Gemini Web, Gemini CLI, Claude, or ChatGPT.
- **Tiny footprint** — the background daemon (`dcp-core`) stays around **2–3 MB RAM**. The desktop window (`dcp`) only uses memory while it is open.
- **Always stays online** — works locally, over `ngrok`, `trycloudflare`, or a permanent Cloudflare Tunnel domain. Reconnects automatically every 5 seconds after sleep or network drops.
- **Built-in privacy & safety** — API keys start with `dcp-`, are hashed with Argon2id, and live inside an encrypted `vault.enc`. `strict` mode hides sensitive files like `.env` and SSH keys; switch to `idc` only when you want full raw access.
- **Fast on every turn** — exposes **14–18 compact tools** instead of bloating your AI with 70+ declarations, and automatically hides tools your machine does not have (no GUI tools on a headless VPS, no Docker tools if Docker is not installed).
- **Auto-updates** — checks GitHub Releases on startup and every 5 minutes in the dashboard, while keeping your tunnel settings intact.

---

## Quick Start

### 1. Install
Download the latest Windows installer (`dcp-windows-amd64-setup.exe`) from [Releases](https://github.com/N1N4U/dcp/releases) and run the wizard. You can pick your ports and connection mode (`Local`, `ngrok`, `trycloudflare`, or `Cloudflared`) during setup.

### 2. Create a key
Open **DCP**, go to **Keys**, and generate a `dcp-` API key. Save it — only its hash is stored on disk.

### 3. Connect your AI
Click **Copy URL** on the dashboard and pick your client:

- **Gemini Web** — paste your `/dcp` URL, leave Client ID/Secret empty, and approve with your `dcp-` key on the consent page.
- **Claude / ChatGPT** — use `https://your-domain/dcp?access_token=dcp-YOUR_KEY`.
- **Gemini CLI** — copy the ready-made JSON block into `~/.gemini/settings.json`.

---

## Privacy

There are no accounts and no telemetry. Everything stays on your machine except the tunnel you choose and update checks against GitHub Releases.

| What leaves your machine | Where it goes |
|---|---|
| Update checks | GitHub Releases (`latest.json`) |
| MCP traffic | Only through the tunnel you enable (`local` stays on your PC) |
| Secrets & keys | Never leave disk; stored encrypted in `vault.enc` |

---

## Technical Details

<details>
<summary><strong>Tools & Profile URLs (18 compact tools, auto-detected per host)</strong></summary>

<br />

DCP compresses 73 legacy tool definitions into **18 flat-schema tools** (no `oneOf`/`anyOf`) and hides tools your host cannot use:

| Tool | Purpose | Visibility |
|---|---|---|
| `read_file` | Read file, 1-based line ranges (`offset`/`limit`), `tail_lines`, or binary base64 | Always |
| `read_files` | Batch-read multiple files in one call (shared 64 KB cap) | Always |
| `apply_patch` | Batch edit/create/delete with `dry_run` and per-edit status | Always |
| `fs_write` | `create`, `write`, `edit`, `delete`, `undo`, `mkdir`, `rmdir`, `move`, `copy` | Always |
| `fs_find` | `list`, `stat`, `glob`, `search` (regex + include glob), `disk_usage` | Always |
| `run` | Default shell, sequential `commands[]` batch, explicit shell, or inline script | Always |
| `proc` | Background jobs & OS processes (`start`, `list`, `output`, `stop`, `os_list`, `os_kill`) | Always |
| `sys` | `stats`, `drives`, `ports`, `env`, `service`, `toolchains`, `test`, `check` | Always |
| `transfer` | `download`, `zip`, `unzip`, `http_local` | Always |
| `git_read` | `status`, `branch`, `diff`, `staged_diff`, `show`, `log` | Always |
| `git_write` | `add`, `commit`, `checkout`, `pull`, `push` | Always |
| `context` | Cross-agent project notes (`get`, `set`) | Always |
| `bridge` | DCP runtime status & audit logs (`status`, `logs`) | Always |
| `net` | `ping`, `dns`, `public_ip` | Always |
| `docker` | `ps`, `logs`, `restart` | Auto: Docker/Podman installed |
| `db_query` | `sqlite`, `postgres`, `redis` | Auto: DB CLI installed |
| `desktop` | `screenshot`, `mouse`, `type_text`, `hotkey`, clipboard, `open`, `notify` | Auto: GUI session |
| `browser` | `list_tabs`, `open_tab` (Chrome/Edge CDP) | Auto: GUI session |

**Profile URLs** (also selectable under **Settings → Default Tool Profile**):
- `/dcp` or `/dcp/full` — full Device Control Protocol (14–18 tools depending on host)
- `/dcp/coding` — lean coding subset (9 tools)
- `/dcp/ops` — server & Docker tools without desktop GUI
- `/dcp/db` — databases only
- `/dcp/desktop` — desktop GUI & browser CDP
- `/dcp/d/{slug}` — hard-jailed single folder/repo

See [docs/ENDPOINTS.md](docs/ENDPOINTS.md) for the complete HTTP, OAuth, and Admin API reference.

</details>

<details>
<summary><strong>Connection Modes (Local, ngrok, trycloudflare, Cloudflared)</strong></summary>

<br />

| Mode | URL | Account Needed |
|---|---|---|
| `local` | `http://127.0.0.1:55555/dcp` | No |
| `ngrok` | `https://<domain>.ngrok-free.app/dcp` | Yes (token saved in `vault.enc`) |
| `cloudflare-quick` | `https://<random>.trycloudflare.com/dcp` | No |
| `cloudflare-named` | `https://your-domain.example/dcp` | Yes (free tier, token saved in `vault.enc`) |

Switch modes, stop/start, or restart tunnels anytime from the dashboard on port `5555`.

</details>

<details>
<summary><strong>CLI Reference</strong></summary>

<br />

```sh
dcp-core init [--admin-port 5555] [--mcp-port 55555] [--tunnel MODE] [--expose-ui]
dcp-core start
dcp-core status
dcp-core key create [--label NAME] [--scope "*|d/slug"] [--ttl "10m|24h|30d|never"]
dcp-core key list
dcp-core key revoke <ID>
dcp-core route add <SLUG> <PATH> [--read-only] [--idc]
dcp-core route remove <SLUG>
dcp-core route list
dcp-core update [--auto-install]
```

</details>

<details>
<summary><strong>Linux / VPS Deployment</strong></summary>

<br />

- **Debian / Ubuntu (`systemd`)** — [deploy/dcp.service](deploy/dcp.service)
- **Alpine (`OpenRC`)** — [deploy/dcp.openrc](deploy/dcp.openrc)
- **Windows (Inno Setup)** — [deploy/dcp-setup.iss](deploy/dcp-setup.iss)
- **Windows (PowerShell helper)** — [deploy/install-windows.ps1](deploy/install-windows.ps1)

</details>

<details>
<summary><strong>Architecture & Build From Source</strong></summary>

<br />

```text
├── crates/
│   ├── dcp-core/       config, path scoping, sensitive detection, redaction, audit log
│   ├── dcp-auth/       AES-256-GCM vault, Argon2id keys, OAuth 2.1 + S256 PKCE
│   ├── dcp-tools/      18 compressed tools, host auto-detection, output caps
│   ├── dcp-tunnel/     local, ngrok, trycloudflare, cloudflared named, 5s watchdog
│   └── dcp-daemon/     axum HTTP servers (MCP + Admin UI), updater, dcp-core binary
├── desktop/            Tauri v2 launcher + system tray (dcp.exe)
├── ui/                 Svelte 5 dashboard embedded via rust-embed
├── deploy/             systemd, OpenRC, Windows setup wizard
└── docs/ENDPOINTS.md   full HTTP, OAuth, Admin API, and tool reference
```

```sh
# 1. Build embedded Svelte 5 UI
cd ui && npm install && npm run build && cd ..

# 2. Build daemon
cargo build --release --bin dcp-core

# 3. Build Tauri desktop launcher (optional)
cargo build --release --manifest-path desktop/Cargo.toml
```

</details>

---

## License

MIT — see [LICENSE](LICENSE).
