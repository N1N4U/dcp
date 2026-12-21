# ◆ DCP — Device Control Protocol

> Lightweight, always-on Rust daemon that exposes any Windows PC, Linux host, or VPS (Debian, Ubuntu, Alpine) to AI assistants over standard MCP — with a permanent custom domain, encrypted `dcp-` API keys, and an embedded browser dashboard that uses zero idle RAM.

```text
  AI Client (Gemini / Claude / ChatGPT / CLI)
      │
      │  HTTPS  (local │ trycloudflare │ ngrok │ cloudflared)
      ▼
  ┌──────────────────────────────────────────────────────────┐
  │  dcp  (single static binary · ~5-15 MB idle RAM)         │
  │                                                          │
  │  ▸ :55555  MCP + Auth   /mcp, /mcp/d/:slug, /mcp/p/:prof │
  │                         /.well-known/*, /oauth/*, /health│
  │  ▸ :5555   Admin UI     embedded Svelte 5 dashboard      │
  └──────────────────────────────────────────────────────────┘
      │
      ▼
  AES-256-GCM vault.enc  •  Argon2id hashes  •  5s wake/retry
```

---

## ▸ Highlights

- `◆` **Single binary, minimal footprint** — written in Rust (`tokio`, `axum`, `rustls`); static musl build runs natively on Alpine with zero OpenSSL.
- `◆` **Embedded Svelte 5 dashboard** — compiled to ~24 kB gzipped static assets inside the binary; zero Node or Vite required at runtime.
- `◆` **Multi-route MCP** — `/mcp` for global home + multi-partition access, `/mcp/d/<slug>` for hard-jailed single-repo access, and `/mcp/p/<profile>` for custom policies.
- `◆` **Persistent encrypted auth** — `dcp-` API keys hashed with **Argon2id** and stored in an **AES-256-GCM** encrypted vault (`vault.enc`), plus persistent OAuth 2.1 with **S256 PKCE**.
- `◆` **4 connection modes** — `local`, `cloudflare-quick` (`trycloudflare.com`), `ngrok` (optional static domain), and `cloudflare-named` (permanent custom domain via `cloudflared --token`).
- `◆` **24x7 sleep/wake resilience** — 5-second reconnect loop and monotonic-vs-wall-clock jump detection automatically restart tunnels after sleep or network drops.
- `◆` **Configurable security modes** — `strict` (redacts/blocks `.env*`, private keys, `.ssh`, secret env dumps) or `idc` (full power while keeping auth enforced). Always-accept (turbo) execution by default.

---

## ▸ Downloads (AMD64)

Built automatically via GitHub Actions on every release tag (`v*`):

| Platform | Artifact | Format |
|----------|----------|--------|
| Windows AMD64 | `dcp-windows-amd64-setup.exe` | Inno Setup wizard (ports, tunnel mode, PATH, autostart) |
| Windows AMD64 | `dcp-windows-amd64-portable.zip` | Portable executable (`dcp.exe`) |
| Debian / Ubuntu AMD64 | `dcp-linux-amd64.deb` | System package with `systemd` unit |
| Linux glibc AMD64 | `dcp-linux-amd64.tar.gz` | Standalone binary (`dcp`) |
| Alpine / musl AMD64 | `dcp-linux-musl-amd64.tar.gz` | Static binary (`dcp`) + OpenRC unit |

---

## ▸ Quick Start

### 1. Initialize

```sh
dcp init --admin-port 5555 --mcp-port 55555 --tunnel local
```

Supported `--tunnel` values: `local`, `cloudflare-quick`, `cloudflare-named`, `ngrok`.

### 2. Create an API key

```sh
# Permanent key for all routes
dcp key create --label gemini --scope "*" --ttl never

# Temporary 10-minute key scoped to a single repo
dcp key create --label temp --scope "d/myapp" --ttl 10m
```

Save the generated `dcp-...` key immediately — only its Argon2id hash is stored on disk.

### 3. Register a repo-jailed route (optional)

```sh
dcp route add myapp /path/to/myapp
```

### 4. Start the daemon

```sh
dcp start
```

- Admin UI › `http://127.0.0.1:5555`
- MCP + Auth › `http://127.0.0.1:55555/mcp`
- Health check › `http://127.0.0.1:55555/health`

---

## ▸ Connecting AI Clients

### Gemini Web (`gemini.google.com`)
1. Go to **Connectors › + Custom › Connect to an MCP server**.
2. Enter `https://your-domain.example/mcp` (or `/mcp/d/<slug>`).
3. Leave Client ID / Client Secret empty and continue.
4. On the DCP OAuth consent page, paste your `dcp-...` key and authorize.

### Gemini CLI (`~/.gemini/settings.json`)
```json
{
  "mcpServers": {
    "dcp": {
      "httpUrl": "https://your-domain.example/mcp",
      "headers": {
        "Authorization": "Bearer dcp-YOUR_KEY"
      }
    }
  }
}
```

### URL-only clients (Claude / ChatGPT)
```text
https://your-domain.example/mcp?access_token=dcp-YOUR_KEY
```

---

## ▸ Tunnel Modes

| Mode | URL | Account Needed | Token Storage |
|------|-----|----------------|---------------|
| `local` | `http://127.0.0.1:55555/mcp` | No | None |
| `cloudflare-quick` | `https://<random>.trycloudflare.com/mcp` | No | None |
| `ngrok` | `https://<domain>.ngrok-free.app/mcp` | Yes | Encrypted in `vault.enc` |
| `cloudflare-named` | `https://your-domain.example/mcp` | Yes (free tier) | Encrypted in `vault.enc` |

Switch modes, update tokens, manage routes, create/revoke `dcp-` keys, and inspect the audit log anytime from the browser dashboard on port `5555`.

---

## ▸ Deploy as a Service

- **Debian / Ubuntu (`systemd`)** › [deploy/dcp.service](deploy/dcp.service)
- **Alpine (`OpenRC`)** › [deploy/dcp.openrc](deploy/dcp.openrc)
- **Windows (Setup Wizard)** › [deploy/dcp-setup.iss](deploy/dcp-setup.iss)
- **Windows (PowerShell helper)** › [deploy/install-windows.ps1](deploy/install-windows.ps1)

---

## ▸ CLI Reference

```text
dcp init [--admin-port 5555] [--mcp-port 55555] [--tunnel MODE] [--expose-ui]
dcp start
dcp status
dcp key create [--label NAME] [--scope "*|d/slug"] [--ttl "10m|24h|30d|never"]
dcp key list
dcp key revoke <ID>
dcp route add <SLUG> <PATH> [--read-only] [--idc]
dcp route remove <SLUG>
dcp route list
dcp auth set-password <USERNAME> <PASSWORD>
```

---

## ▸ Project Layout

```text
├── crates/
│   ├── dcp-core/       config, path scoping, sensitive detection, redaction, audit log
│   ├── dcp-auth/       AES-256-GCM vault, Argon2id keys/passwords, OAuth 2.1 + S256 PKCE
│   ├── dcp-tools/      filesystem, edit, glob, search, git, shell, drives, system stats
│   ├── dcp-tunnel/     local, trycloudflare, cloudflared named, ngrok, 5s wake supervisor
│   └── dcp-daemon/     axum HTTP servers (MCP + Admin UI) and dcp CLI binary
├── ui/                 Svelte 5 dashboard (Vite build embedded via rust-embed)
├── deploy/             systemd, OpenRC, Windows Inno Setup wizard, PowerShell helper
└── docs/ENDPOINTS.md   full HTTP, OAuth, Admin API, and MCP tool reference
```

---

## ▸ Build From Source

```sh
# 1. Build embedded Svelte 5 UI
cd ui && npm install && npm run build && cd ..

# 2. Build Rust binary
cargo build --release --bin dcp
```

See [docs/ENDPOINTS.md](docs/ENDPOINTS.md) for the complete endpoint and tool specification.

---

## ▸ License

MIT — see [LICENSE](LICENSE).
