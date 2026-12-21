# DCP — Device Control Protocol (MCP, Auth & Admin Endpoints)

This document covers:
1. **Existing endpoints & tools** carried over from `trash/local-bridge-mcp` (read-only reference).
2. **New DCP endpoints** (HTTP routes, multi-repo routing, auth providers, admin API, and new MCP tools).

---

## 1. HTTP & Protocol Routes

### 1.1 Existing in `local-bridge-mcp`

| Method | Path | Auth | Purpose |
|--------|------|------|---------|
| `POST` / `GET` / `DELETE` | `/mcp` | Bearer / `X-LocalBridge-Token` / `?access_token=` | Streamable HTTP MCP transport (`Mcp-Session-Id` session header) |
| `OPTIONS` | `*` | None | CORS preflight |
| `GET` | `/.well-known/oauth-protected-resource` | None | RFC 9728 OAuth protected resource metadata |
| `GET` | `/.well-known/oauth-protected-resource/mcp` | None | Path-scoped variant of above |
| `GET` | `/.well-known/oauth-authorization-server` | None | RFC 8414 OAuth AS metadata |
| `GET` | `/.well-known/openid-configuration` | None | OIDC discovery alias (for Gemini/other clients) |
| `POST` | `/oauth/register` | None | Dynamic Client Registration (RFC 7591) |
| `GET` / `POST` | `/oauth/authorize` | Master token (form) | Consent page issuing authorization code |
| `POST` | `/oauth/token` | Auth code / refresh | Token exchange (`authorization_code`, `refresh_token`) |

### 1.2 New in DCP (Public / Tunnel-facing MCP port)

Default bind: `127.0.0.1:55555` (user-configurable during install & in dashboard).

All MCP endpoints **and** auth/OAuth login routes live on this port so a single tunnel URL (Cloudflare, ngrok, etc.) handles everything without exposing the admin dashboard.

| Method | Path | Auth | Purpose |
|--------|------|------|---------|
| `GET` | `/health` | None | Lightweight liveness probe (used by 5s watchdog & tunnels) |
| `POST` / `GET` / `DELETE` | `/mcp` | Scoped API Key / OAuth token | Default PC mode (starts at user home dir, can access configured drives/partitions) |
| `POST` / `GET` / `DELETE` | `/mcp/d/{slug}` | Scoped API Key / OAuth token | Hard-jailed single-repo/folder endpoint (e.g. `https://pc.n1n4u.in/mcp/d/myapp`) |
| `POST` / `GET` / `DELETE` | `/mcp/p/{profile}` | Scoped API Key / OAuth token | Named profile endpoint (e.g. `coding`, `readonly`, `ops`) with custom tool/sensitive rules |
| `GET` | `/.well-known/oauth-protected-resource/mcp/d/{slug}` | None | Per-repo OAuth discovery so Gemini/Claude bind OAuth to that exact repo URL |
| `GET` | `/.well-known/oauth-protected-resource/mcp/p/{profile}` | None | Per-profile OAuth discovery |
| `GET` | `/auth/google/login` | None | Start Google OAuth 2.0 login (PKCE + `state`) |
| `GET` | `/auth/google/callback` | None | Google OAuth callback (verifies allowlisted email/sub) |
| `GET` | `/auth/discord/login` | None | Start Discord OAuth 2.0 login (PKCE + `state`) |
| `GET` | `/auth/discord/callback` | None | Discord OAuth callback (verifies allowlisted Discord user ID) |
| `POST` | `/auth/password/login` | Username + Password | Local login (Argon2id hash verification, rate-limited) |
| `POST` | `/auth/logout` | Session cookie | Revoke current browser/OAuth consent session |
| `GET` | `/ui/*` *(optional)* | Session cookie | Mounted **only** if user enables single-tunnel UI sharing (`expose_ui = true`) |

### 1.3 New in DCP (Admin UI port — separate by default)

Default bind: `127.0.0.1:5555` (user-configurable). Never exposed publicly unless explicitly toggled or routed via a separate Cloudflare Tunnel hostname (e.g. `admin.pc.n1n4u.in`).

| Method | Path | Purpose |
|--------|------|---------|
| `GET` | `/` & `/assets/*` | Embedded Svelte 5 static bundle (zero RAM when idle; runs in browser) |
| `GET` | `/api/status` | Daemon uptime, OS, active tunnel URL, reconnect state, wake count, RAM usage |
| `GET` / `PUT` | `/api/config` | Read/update ports, default root, sensitive mode (`strict` / `idc`), auto-accept mode |
| `GET` / `POST` / `DELETE` | `/api/routes` & `/api/routes/{slug}` | Manage `/mcp/d/{slug}` folder aliases and `/mcp/p/{profile}` presets |
| `GET` / `POST` / `DELETE` | `/api/keys` & `/api/keys/{id}` | Create/list/revoke API keys (persistent or TTL like `10m`, `24h`, `never`) scoped to `/mcp` or `/mcp/d/{slug}` |
| `GET` / `POST` / `DELETE` | `/api/oauth/clients` & `/api/oauth/sessions` | Inspect/revoke connected Gemini/Claude/ChatGPT OAuth clients and refresh tokens |
| `GET` / `PUT` | `/api/auth/providers` | Configure Username/Password, Google OAuth, Discord OAuth allowlists |
| `GET` / `POST` | `/api/tunnel` & `/api/tunnel/{action}` | Inspect/switch/restart mode (`local`, `cloudflare-quick`, `cloudflare-named`, `ngrok`) |
| `POST` | `/api/tunnel/check-deps` | Detect if `cloudflared` / `ngrok` is installed and install/update on demand |
| `GET` | `/api/audit` | Paginated audit log (no raw file contents or secret values) |
| `GET` | `/api/events` | SSE stream pushing tunnel status, reconnects, and live tool call logs to the dashboard |
| `GET` / `POST` | `/api/system/keep-awake` | Toggle opt-in stay-awake mode (`SetThreadExecutionState` / `systemd-inhibit`) |

---

## 2. Existing MCP Tools (`local-bridge-mcp` — 37 tools)

### 2.1 Files & Directories (11 — portable)
| Tool | Purpose |
|------|---------|
| `read_file` | Read file contents (line/range bounded) |
| `glob_files` | Find files matching glob pattern |
| `search_file` | Ripgrep-style content search |
| `write_file` | Replace entire file |
| `edit_file` | Surgical exact-text replacement |
| `apply_patch` | Apply structured multi-file patch |
| `undo_edit` | Revert most recent bridge edit |
| `create_file` | Create new file |
| `delete_file` | Delete file (respects protected paths unless IDC mode) |
| `create_directory` | Create directory |
| `delete_directory` | Delete directory tree |

### 2.2 Git (6 — portable via `git` CLI)
| Tool | Purpose |
|------|---------|
| `git_status` | Porcelain status summary |
| `git_branch` | Current branch & upstream |
| `git_diff` | Bounded unstaged diff |
| `git_log` | Commit history |
| `git_show` | Show commit/revision |
| `git_staged_diff` | Staged diff |

### 2.3 Execution, Processes & Runtime (12 — portable)
| Tool | Purpose |
|------|---------|
| `run_command` | Run finite shell command (timeout + bounded output + redaction) |
| `start_process` | Launch background managed process |
| `read_process_output` | Read managed process stdout/stderr |
| `send_process_input` | Write to managed process stdin |
| `stop_process` | Graceful stop / force kill |
| `list_processes` | List bridge-managed processes |
| `read_terminal` | Recent output from managed processes |
| `run_tests` | Auto-detect and run project test suite |
| `list_local_servers` | Listening localhost ports inferred from managed processes |
| `http_request` | HTTP requests to `localhost` / `127.0.0.1` |
| `get_environment` | Safe OS/runtime metadata (no secret env dumps unless IDC mode) |
| `get_workspace_info` | Root folders, detected project type, git summary |

### 2.4 Shared Agent Context (2 — portable)
| Tool | Purpose |
|------|---------|
| `get_project_context` | Read persisted cross-agent project notes |
| `update_project_context` | Save summary, tasks, TODOs, conventions |

### 2.5 VS Code–Coupled (6 — why they differ outside VS Code)
| Tool | Why it depended on VS Code | Plan in PC Bridge |
|------|---------------------------|-------------------|
| `get_active_editor` | Reads the open tab, cursor line & selection inside VS Code | Drop in headless mode; future optional VS Code companion extension can push this to the Rust daemon |
| `get_diagnostics` | Reads red squigglies from VS Code's live language servers | Optional Phase 2: run CLI checkers (`cargo check`, `tsc --noEmit`, `ruff`) or LSP |
| `lsp_document_symbols` | Calls `vscode.executeDocumentSymbolProvider` | Optional Phase 2: talk directly to `rust-analyzer` / `tsserver` / `pyright` |
| `lsp_go_to_definition` | Calls `vscode.executeDefinitionProvider` | Optional Phase 2: direct LSP proxy |
| `lsp_find_references` | Calls `vscode.executeReferenceProvider` | Optional Phase 2: direct LSP proxy |
| `lsp_hover` | Calls `vscode.executeHoverProvider` | Optional Phase 2: direct LSP proxy |

---

## 3. New MCP Tools We Can Create for DCP

Grouped so you can enable/disable whole categories per endpoint (`/mcp`, `/mcp/d/{slug}`, `/mcp/p/{profile}`).

### 3.1 Whole-PC & Storage Discovery
| Tool | Purpose |
|------|---------|
| `list_drives` | List drives/partitions/mount points (`C:\`, `D:\`, `/`, `/mnt/...`) with free/total space |
| `list_directory` | Browse directory entries (size, modified time, type) across home or other partitions |
| `file_stat` | File/folder metadata, permissions, SHA-256 hash |
| `move_path` | Rename or move files/directories |
| `copy_path` | Copy files/directories |
| `list_routes` | List registered `/mcp/d/{slug}` project aliases |

### 3.2 System Monitoring & Control
| Tool | Purpose |
|------|---------|
| `get_system_stats` | CPU, RAM, disk, network, uptime, battery/charging state, hostname |
| `list_os_processes` | Inspect running OS processes (PID, name, CPU, RAM) |
| `kill_os_process` | Terminate a process by PID (policy-gated) |
| `list_listening_ports` | Actual local TCP listening ports across the PC |
| `get_clipboard` / `set_clipboard` | Read/write clipboard (optional, off by default on headless VPS) |
| `send_notification` | Native OS desktop notification |
| `open_path_or_url` | Open file or URL in default OS app (desktop only) |
| `service_status` | Inspect `systemd` / OpenRC / Windows service status |

### 3.3 Git Write & Repo Management (beyond read-only)
| Tool | Purpose |
|------|---------|
| `git_add` | Stage specific files |
| `git_commit` | Create commit |
| `git_checkout` | Switch or create branch |
| `git_clone` | Clone repo into a folder and optionally register `/mcp/d/{slug}` |
| `git_pull` / `git_push` | Sync with remote |

### 3.4 Transfer & Diagnostics
| Tool | Purpose |
|------|---------|
| `read_file_binary_b64` | Bounded binary read (screenshots/small assets) |
| `download_file` | Fetch a URL directly to disk on the PC |
| `run_diagnostics` | Headless CLI check (`cargo check`, `tsc --noEmit`, `eslint`, `ruff`, `go vet`) |
| `tail_log` | Efficiently tail large log files (last N lines or byte offset) |
| `disk_usage` | Directory size summary (find what's eating disk space) |
| `archive_extract` / `archive_create` | Zip / tar.gz handling |

### 3.5 Bridge Self-Management (optional, owner-scoped only)
| Tool | Purpose |
|------|---------|
| `bridge_status` | Tunnel health, uptime, reconnect count, active MCP sessions |
| `bridge_register_route` | Register a new `/mcp/d/{slug}` folder mapping from chat |
| `bridge_logs` | Read recent redacted daemon logs |
