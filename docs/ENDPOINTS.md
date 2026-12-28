# DCP — Endpoints & Tool Reference

Complete reference for DCP's HTTP routes, OAuth 2.1 flow, Admin API, and compressed MCP toolset.

---

## 1. Public / Tunnel-Facing MCP Port

Default bind: `127.0.0.1:55555` (user-configurable). All MCP and OAuth routes live on this port so a single tunnel URL handles everything without exposing the Admin UI.

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `GET` | `/health` | None | Liveness probe (tunnel health & watchdog) |
| `POST` / `GET` / `DELETE` | `/dcp` | Bearer / `X-LocalBridge-Token` / `?access_token=` | Default MCP endpoint (uses `default_profile`, default `full`) |
| `POST` / `GET` / `DELETE` | `/dcp/coding` | Same | Shorthand for `coding` profile (9 tools) |
| `POST` / `GET` / `DELETE` | `/dcp/ops` | Same | Shorthand for `ops` profile (no desktop GUI) |
| `POST` / `GET` / `DELETE` | `/dcp/db` | Same | Shorthand for `db` profile (databases) |
| `POST` / `GET` / `DELETE` | `/dcp/desktop` | Same | Shorthand for `desktop` profile (GUI + CDP) |
| `POST` / `GET` / `DELETE` | `/dcp/full` | Same | Shorthand for `full` profile (all host-available tools) |
| `POST` / `GET` / `DELETE` | `/dcp/p/{profile}` | Same | Named profile endpoint (built-in or custom in `config.toml`) |
| `POST` / `GET` / `DELETE` | `/dcp/d/{slug}` | Same | Hard-jailed single-folder / repo route |
| `POST` / `GET` / `DELETE` | `/mcp`, `/mcp/d/{slug}`, `/mcp/p/{profile}` | Same | Backwards-compatible aliases for `/dcp*` |
| `GET` | `/.well-known/oauth-protected-resource` | None | RFC 9728 OAuth protected resource metadata (+ `/dcp*` & `/mcp*` variants) |
| `GET` | `/.well-known/oauth-authorization-server` | None | RFC 8414 OAuth AS metadata |
| `GET` | `/.well-known/openid-configuration` | None | OIDC discovery alias |
| `POST` | `/oauth/register` | None | Dynamic Client Registration (RFC 7591) |
| `GET` / `POST` | `/oauth/authorize` | `dcp-` key (form) | Consent page issuing authorization code |
| `POST` | `/oauth/token` | Auth code / refresh | Token exchange (`authorization_code`, `refresh_token`, S256 PKCE) |
| `GET` | `/ui/*` *(optional)* | Session | Mounted only when `expose_ui = true` |

---

## 2. Admin UI Port (Local Only)

Default bind: `127.0.0.1:5555` (user-configurable). Protected by an in-memory startup `admin_token` (`x-dcp-admin` header, `Authorization: Bearer`, or `?admin_token=` for SSE).

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/` & `/assets/*` | Embedded Svelte 5 dashboard |
| `GET` | `/api/status` | Uptime, OS, hostname, RAM, CPU %, active profile, tunnel state |
| `GET` / `PUT` | `/api/config` | Read/update `sensitive_mode`, `default_profile`, `expose_ui`, `auto_accept`, `retry_interval_secs`, tunnel fields |
| `GET` / `POST` / `DELETE` | `/api/routes` & `/api/routes/{slug}` | Manage `/dcp/d/{slug}` hard-jailed folder routes |
| `GET` / `POST` / `DELETE` | `/api/keys` & `/api/keys/{id}` | Create/list/revoke Argon2id-hashed `dcp-` API keys |
| `GET` | `/api/tunnel` | Current tunnel mode, status, public URL, vault secret flags |
| `POST` | `/api/tunnel/configure` | Save mode/domain/tokens and optionally restart tunnel |
| `POST` | `/api/tunnel/stop` | Stop the active tunnel process |
| `POST` | `/api/tunnel/restart` | Restart the active tunnel process |
| `POST` | `/api/tunnel/check-deps` | Check if `cloudflared` and `ngrok` CLIs are installed |
| `POST` | `/api/tunnel/install-dep` | Install missing `cloudflared` or `ngrok` CLI |
| `GET` | `/api/update/check` | Check GitHub `latest.json` against current version & build SHA |
| `POST` | `/api/update/download` | Download, verify SHA-256, and launch `/SILENT` installer on Windows |
| `GET` | `/api/audit` | Recent tool call audit entries (expandable request/output inspector) |
| `GET` | `/api/events` | SSE stream pushing live tool calls and tunnel state updates |

---

## 3. MCP Tools (18 Flat-Schema Tools)

All tool schemas use flat JSON objects with `op` enums (no `oneOf`/`anyOf`) for full compatibility across Gemini, Claude, ChatGPT, and CLI MCP clients.

| Tool | Risk | Auto-Show Rule | Operations / Options |
|---|---|---|---|
| `read_file` | `read` | Always | `path`, `offset` (1-based), `limit`, `tail_lines`, `binary_b64` |
| `read_files` | `read` | Always | `paths[]`, `limit`, `max_bytes_per_file` (shared 64 KB cap) |
| `apply_patch` | `edit` | Always | `edits[]` (`op: edit\|create\|delete`), `dry_run`, returns per-edit JSON status |
| `fs_write` | `edit` | Always | `op: create\|write\|edit\|delete\|undo\|mkdir\|rmdir\|move\|copy` |
| `fs_find` | `read` | Always | `op: list\|stat\|glob\|search\|disk_usage` (`include`, `is_regex`, `case_sensitive`, `max_results`, default ignores) |
| `run` | `system` | Always | `command`, `commands[]` (sequential batch), `shell`, or `lang`+`code` (last 200 lines / 16 KB cap) |
| `proc` | `system` | Always | `op: start\|list\|output\|stop\|os_list\|os_kill` (output capped to last 200 lines / 16 KB) |
| `sys` | `read` | Always | `op: stats\|drives\|ports\|env\|service\|toolchains\|test\|check` (`test` enforces writable check) |
| `transfer` | `edit` | Always | `op: download\|zip\|unzip\|http_local` |
| `git_read` | `read` | Always | `op: status\|branch\|diff\|staged_diff\|show\|log` (`path`, `max_lines` default 300) |
| `git_write` | `edit` | Always | `op: add\|commit\|checkout\|pull\|push` |
| `context` | `edit` | Always | `op: get\|set` |
| `bridge` | `read` | Always | `op: status\|logs` |
| `net` | `read` | Always | `op: ping\|dns\|public_ip` |
| `docker` | `system` | `docker` or `podman` on `PATH` | `op: ps\|logs\|restart` (logs capped to last 200 lines / 16 KB) |
| `db_query` | `system` | `sqlite3`, `psql`, or `redis-cli` on `PATH` | `engine: sqlite\|postgres\|redis`, `query`, `path`/`dsn`/`url` |
| `desktop` | `system` | GUI session detected | `op: screenshot\|mouse\|type_text\|hotkey\|get_clipboard\|set_clipboard\|open\|notify` |
| `browser` | `system` | GUI session detected | `op: list_tabs\|open_tab` (CDP port default `9222`) |

### Read-Only Enforcement
When `read_only = true` on a route or profile, `tools/list` returns only `read` tools, and write/system calls are rejected inside `call_tool()`.

### Legacy Tool Aliases
Older tool names (`git_status`, `git_diff`, `docker_ps`, `sqlite_query`, `take_screenshot`, `list_directory`, `search_file`, `glob_files`, `run_command`, etc.) remain wired inside `call_tool()` as silent aliases so existing prompts continue working without inflating `tools/list`.

---

## 4. Built-In Profiles

| Profile | Route | Tools Included |
|---|---|---|
| `full` *(default)* | `/dcp`, `/dcp/full` | All 18 tools (auto-filtered to 14–18 for current host) |
| `coding` | `/dcp/coding` | `read_file`, `read_files`, `apply_patch`, `fs_write`, `fs_find`, `run`, `git_read`, `git_write`, `context` (9 tools) |
| `ops` | `/dcp/ops` | Everything except `desktop` and `browser` |
| `db` | `/dcp/db` | `db_query`, `read_file`, `fs_find`, `bridge` |
| `desktop` | `/dcp/desktop` | `desktop`, `browser`, `read_file`, `fs_find` |
