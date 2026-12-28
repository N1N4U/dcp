# Contributing to DCP

Thanks for helping improve DCP.

## Prerequisites
- Rust `1.82+` (`cargo`)
- Node.js `20+` (`npm`) for the Svelte 5 dashboard in `ui/`

## Local Development

```sh
# Build the embedded Svelte 5 UI
cd ui && npm install && npm run build && cd ..

# Run workspace tests
cargo test --workspace

# Run the daemon locally
cargo run --bin dcp-core -- start
```

On Windows, you can also run `run.bat` to stop running DCP processes, rebuild the UI and daemon, and launch the dashboard on `http://127.0.0.1:5555`.

## Submitting Changes
1. Keep changes focused and small.
2. Run `cargo test --workspace` and `cd ui && npm run build` before opening a PR.
3. For new MCP tools, keep JSON schemas flat (avoid `oneOf`/`anyOf`) and assign an accurate `ToolRisk` tag (`Read`, `Edit`, `System`).
4. Do not commit local secrets, `vault.enc`, or `desktop/Cargo.lock` / `desktop/gen/`.
