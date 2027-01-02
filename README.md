<p align="center">
  <img src="desktop/icons/icon.png" width="76" alt="DCP logo" />
</p>

<h1 align="center">DCP</h1>

<p align="center">
  <strong>Device Control Protocol</strong> — lightweight always-on Rust MCP app to control any device.
</p>

<p align="center">
  <a href="https://github.com/N1N4U/dcp/releases"><img src="https://img.shields.io/github/v/release/N1N4U/dcp?include_prereleases&style=flat-square&label=release" alt="Release" /></a>
  <a href="https://github.com/N1N4U/dcp/actions"><img src="https://img.shields.io/github/actions/workflow/status/N1N4U/dcp/release.yml?style=flat-square&label=build" alt="Build" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-blue?style=flat-square" alt="License" /></a>
</p>

<p align="center">
  <a href="https://github.com/N1N4U/dcp/releases">Download</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#vps--linux-setup">VPS / Linux</a> ·
  <a href="docs/ENDPOINTS.md">Endpoints</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

<p align="center">
  <img src="docs/images/dashboard.png" width="100%" alt="DCP Dashboard" />
</p>

---

DCP runs quietly in the background and gives AI assistants like Gemini, Claude, and ChatGPT one secure link to read files, run commands, manage projects, and control your device from anywhere.

## <img src="https://api.iconify.design/lucide/sparkles.svg?color=%2358a6ff" width="18" align="absmiddle" /> What it does

- <img src="https://api.iconify.design/lucide/link-2.svg?color=%2358a6ff" width="15" align="absmiddle" /> **One link for your AI** — connect `https://your-domain/dcp` once to Gemini Web, Gemini CLI, Claude, or ChatGPT.
- <img src="https://api.iconify.design/lucide/feather.svg?color=%2358a6ff" width="15" align="absmiddle" /> **Tiny & quiet** — runs in the background; the dashboard only uses memory while it is open.
- <img src="https://api.iconify.design/lucide/refresh-cw.svg?color=%2358a6ff" width="15" align="absmiddle" /> **Always stays online** — reconnects automatically after sleep or network drops.
- <img src="https://api.iconify.design/lucide/shield-check.svg?color=%2358a6ff" width="15" align="absmiddle" /> **Built-in privacy & safety** — encrypted `dcp-` API keys on disk. `strict` mode hides sensitive files like `.env` and SSH keys; switch to `idc` only when you want full access.
- <img src="https://api.iconify.design/lucide/zap.svg?color=%2358a6ff" width="15" align="absmiddle" /> **Fast on every turn** — exposes a small set of compact tools instead of 70+ declarations, and automatically hides tools your machine does not have.
- <img src="https://api.iconify.design/lucide/arrow-up-circle.svg?color=%2358a6ff" width="15" align="absmiddle" /> **Auto-updates** — checks GitHub Releases automatically while keeping your settings intact.

---

## <img src="https://api.iconify.design/lucide/download.svg?color=%2358a6ff" width="18" align="absmiddle" /> Quick Start

### ▸ Windows
Download the online installer (`dcp-windows-amd64-setup.exe`, ~1.9 MB) from [Releases](https://github.com/N1N4U/dcp/releases) — it fetches `dcp-windows-amd64-portable.zip`, sets up PATH/autostart, and handles uninstall (with options to keep/delete data and remove `cloudflared`/`ngrok`).

### ▸ Linux / VPS (Debian, Ubuntu, Fedora, Arch, Alpine — `amd64` & `arm64`)
```sh
curl -fsSL https://raw.githubusercontent.com/N1N4U/dcp/main/devices/vps/install.sh | sh
```

### ▸ Linux Desktop (`amd64` & `arm64`)
```sh
curl -fsSL https://raw.githubusercontent.com/N1N4U/dcp/main/devices/linux/install.sh | sh
```

### ▸ macOS (Apple Silicon & Intel)
1. Download `dcp-macos-universal.dmg` from [Releases](https://github.com/N1N4U/dcp/releases) and open it.
2. Drag **DCP.app** to **Applications**, then eject the disk image.
3. Open **DCP** from Applications. The app starts its bundled daemon and opens the dashboard.

Closing the window keeps DCP running. Use the menu bar icon to reopen it or choose **Stop Daemon & Quit** before replacing the app with a newer version.

The app is ad-hoc signed and is not notarized by Apple. macOS may block it on first launch. Only if you trust the download, go to **System Settings → Privacy & Security** and choose **Open Anyway** for DCP.

For terminal access, run `/Applications/DCP.app/Contents/MacOS/dcp status` after installation.

### ▸ Connect your AI
1. Open **DCP**, go to **API Keys**, and generate a `dcp-` API key.
2. Click your endpoint pill (or **Copy URL**) on the dashboard:
   - `◆` **Web AI (Gemini / Claude / ChatGPT)** — paste `https://your-domain/dcp`, pick **OAuth**, and approve with your `dcp-` key on the consent page.
   - `◆` **CLI / IDE (Gemini CLI, Cursor, Windsurf, VS Code, Claude Code)** — copy the **Bearer JSON** block.

---

## <img src="https://api.iconify.design/lucide/network.svg?color=%2358a6ff" width="18" align="absmiddle" /> Connection Modes

<p align="center">
  <img src="docs/images/tunnels.png" width="100%" alt="DCP Tunnel Modes" />
</p>

| Mode | URL | Account Needed |
|---|---|---|
| `local` | `http://127.0.0.1:55555/dcp` | No |
| `ngrok` | `https://<domain>.ngrok-free.app/dcp` | Yes (token saved in `vault.enc`) |
| `cloudflare-quick` | `https://<random>.trycloudflare.com/dcp` | No |
| `cloudflare-named` | `https://your-domain.example/dcp` | Yes (free tier, token saved in `vault.enc`) |

Switch modes, stop/start, or restart tunnels anytime from the dashboard on port `5555`.

---

## <img src="https://api.iconify.design/lucide/server.svg?color=%2358a6ff" width="18" align="absmiddle" /> VPS / Linux Setup

One command installs the binary, runs interactive setup (port + tunnel mode), creates your first API key, enables the `systemd`/`OpenRC` service, and starts DCP:

```sh
curl -fsSL https://raw.githubusercontent.com/N1N4U/dcp/main/devices/vps/install.sh | sh
```

Common CLI commands:

```sh
dcp.sh start       # Enable on boot & start service
dcp.sh stop        # Stop & disable on boot (stays stopped after reboot)
dcp.sh restart     # Restart service
dcp.sh logs        # View recent logs
dcp status
dcp key list
dcp key create --label gemini --scope "*" --ttl never
dcp key revoke <ID>
dcp update [--auto-install]
dcp.sh uninstall
```

**Manual service files (optional):**
- `›` Debian / Ubuntu (`systemd`) — [deploy/dcp.service](deploy/dcp.service)
- `›` Alpine (`OpenRC`) — [deploy/dcp.openrc](deploy/dcp.openrc)
- `›` Windows (Inno Setup) — [deploy/dcp-setup.iss](deploy/dcp-setup.iss)
- `›` Windows (PowerShell helper) — [deploy/install-windows.ps1](deploy/install-windows.ps1)

---

## <img src="https://api.iconify.design/lucide/lock.svg?color=%2358a6ff" width="18" align="absmiddle" /> Privacy

There are no accounts and no telemetry. Everything stays on your machine except the tunnel you choose and update checks against GitHub Releases.

| What leaves your machine | Where it goes |
|---|---|
| Update checks | GitHub Releases (`latest.json`) |
| MCP traffic | Only through the tunnel you enable (`local` stays on your PC) |
| Secrets & keys | Never leave disk; stored encrypted in `vault.enc` |

---

## <img src="https://api.iconify.design/lucide/map.svg?color=%2358a6ff" width="18" align="absmiddle" /> Roadmap

- [x] Windows desktop app (`dcp` + `dcp-web`) with tiny online `setup.exe`, `portable.zip` updates, and custom uninstaller
- [x] Verified with **Gemini**, **Claude**, and **ChatGPT** over `local`, `ngrok`, `trycloudflare`, and `Cloudflared`
- [x] 18 flat-schema tools with OS/CLI auto-detection
- [x] Linux VPS & Desktop builds (`amd64` + `arm64`) with interactive `install.sh` and `dcp.sh`
- [x] macOS universal `.dmg` (`lipo`: Apple Silicon + Intel)
- [ ] Android companion app (Flutter universal APK)
- [ ] Code-signed installers

---

## <img src="https://api.iconify.design/lucide/code-2.svg?color=%2358a6ff" width="18" align="absmiddle" /> Technical Details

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
- `›` `/dcp` or `/dcp/full` — full Device Control Protocol (14–18 tools depending on host)
- `›` `/dcp/coding` — lean coding subset (9 tools)
- `›` `/dcp/ops` — server & Docker tools without desktop GUI
- `›` `/dcp/db` — databases only
- `›` `/dcp/desktop` — desktop GUI & browser CDP
- `›` `/dcp/d/{slug}` — hard-jailed single folder/repo

See [docs/ENDPOINTS.md](docs/ENDPOINTS.md) for the complete HTTP, OAuth, and Admin API reference.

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
├── devices/            platform installers (vps/, linux/)
├── cli/                portable CLI wrapper (dcp.sh)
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

## <img src="https://api.iconify.design/lucide/heart-handshake.svg?color=%2358a6ff" width="18" align="absmiddle" /> Contributing & Security

- `◆` Found a bug or want to contribute? Read [CONTRIBUTING.md](CONTRIBUTING.md).
- `◆` Found a security issue? Please report it privately — see [SECURITY.md](SECURITY.md).

## <img src="https://api.iconify.design/lucide/scale.svg?color=%2358a6ff" width="18" align="absmiddle" /> License

GPL-3.0 — see [LICENSE](LICENSE).
