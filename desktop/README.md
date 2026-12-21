# ◆ DCP Desktop (Tauri v2)

Optional native desktop window for **DCP — Device Control Protocol**.

## Architecture

- **`dcp` (background daemon)** — runs 24x7 with minimal RAM (~5–15 MB). Serves MCP + Auth on `:55555` and Admin UI on `:5555`.
- **`dcp-desktop` (this Tauri v2 wrapper)** — thin launcher that:
  1. Checks if `127.0.0.1:5555` is already running; if not, spawns `dcp start` detached with no console window.
  2. Opens the exact same Svelte 5 Hex/VS Code UI in a native WebView window.
  3. **Exits completely when you close the window** so WebView2 uses **0 MB** while `dcp` keeps running 24x7.

## Build locally

```sh
# 1. Build UI
cd ../ui && npm run build

# 2. Build Tauri desktop binary (requires Tauri v2 CLI)
cd ../desktop && cargo install tauri-cli --version "^2" --locked && cargo tauri build
```

Kept outside the root Cargo workspace so Linux/Alpine headless server builds stay fast with zero WebView/GTK dependencies.
