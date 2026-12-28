# Changelog

All notable changes to DCP are documented here.

## Unreleased (dev)
- Compressed 73 legacy MCP tools into **18 flat-schema tools** with runtime OS/CLI auto-detection (no GUI tools on headless VPS, no Docker/DB tools when CLIs are missing).
- Added shorthand profile URLs: `/dcp/coding`, `/dcp/ops`, `/dcp/db`, `/dcp/desktop`, `/dcp/full`.
- Added 1-based line ranges and `tail_lines` to `read_file`, batch `read_files`, compact `list`, regex + include-glob search, and output caps (`200 lines / 16 KB`).
- Added sequential `commands[]` batch execution to `run` and per-edit status + `dry_run` to `apply_patch`.
- Added auto-update on startup, 5-minute background update check, SHA-based version comparison, and config preservation across updates.
- Added tunnel Stop/Start & Restart controls, transparent app icons, and cleaner API Keys table.
- Switched license to **GPL-3.0**.
