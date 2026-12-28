# Changelog

All notable changes to DCP are documented here.

## Unreleased (dev)
- **Multi-platform parallel CI:** Windows (`setup.exe` online bootstrapper + `portable.zip`), Linux VPS/Desktop (`dcp-linux-amd64.tar.gz` + `dcp-linux-arm64.tar.gz`), and macOS universal (`dcp-macos-universal.dmg` via `lipo`).
- **Auto-generated release notes** included in GitHub Releases and `latest.json`, displayed in the **Updates** tab.
- **Windows direct `portable.zip` updates** and custom **Uninstall** prompts (keep/delete data, remove `cloudflared`/`ngrok`) plus **Settings → Danger Zone → Uninstall** button.
- **Verified with Gemini, Claude, and ChatGPT** (removed `/.well-known/openid-configuration` alias and omitted `null` `client_secret` in RFC 7591 registration).
- **UI polish:** single collapsible sidebar, custom animated dropdowns (`Select.svelte`), motion polish, dedicated Updates & Live Logs tabs, categorized Settings (startup toggles, ports, retention, encrypted backup/restore), Connected OAuth Clients list, top-center toasts, duplicate key validation, and friendly client-name detection.
- **Binary rename:** always-on daemon is `dcp.exe`, Tauri UI launcher + tray is `dcp-web.exe`.
- **18 flat-schema MCP tools** (compressed from 73) with runtime OS/CLI auto-detection, line ranges, batch `read_files`, regex search, `commands[]` batching, and output caps.
- Switched license to **GPL-3.0**.
