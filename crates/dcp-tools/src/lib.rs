mod extra;
mod extra2;

use anyhow::{anyhow, Result};
use dcp_core::{
    classify_command, is_protected_delete, is_sensitive_path, redact_secrets, truncate_utf8,
    AccessScope, CommandRisk, SensitiveMode,
};
use globset::Glob;
use ignore::WalkBuilder;
use regex::RegexBuilder;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use sysinfo::{Disks, Pid, System};
use tokio::process::Command;

const MAX_READ_BYTES: usize = 64 * 1024;
const MAX_BATCH_BYTES: usize = 64 * 1024;
const MAX_CMD_BYTES: usize = 16 * 1024;
const MAX_CMD_LINES: usize = 200;
const MAX_DIFF_LINES: usize = 300;
const DEFAULT_CMD_TIMEOUT_SECS: u64 = 120;

const DEFAULT_IGNORES: &[&str] = &[
    "node_modules",
    ".git",
    "dist",
    ".next",
    "logs",
    "target",
    "build",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ToolRisk {
    Read,
    Edit,
    System,
}

struct ToolSpec {
    name: &'static str,
    risk: ToolRisk,
    def: Value,
}

#[derive(Debug, Clone)]
pub struct ToolContext {
    pub scope: AccessScope,
    pub sensitive_mode: SensitiveMode,
    pub read_only: bool,
    pub profile: String,
    pub allowed_tools: Vec<String>,
    pub blocked_tools: Vec<String>,
    pub data_dir: PathBuf,
}

const CODING_PROFILE: &[&str] = &[
    "read_file",
    "read_files",
    "create_file",
    "edit_file",
    "apply_patch",
    "list_directory",
    "search_file",
    "glob_files",
    "run_command",
    "git_read",
    "git_write",
    "get_project_context",
    "update_project_context",
];

const OPS_EXTRA: &[&str] = &[
    "docker",
    "net",
    "start_process",
    "list_processes",
    "read_process_output",
    "stop_process",
    "list_listening_ports",
    "service_status",
    "detect_toolchains",
    "run_tests",
    "run_diagnostics",
    "disk_usage",
    "tail_log",
    "list_drives",
    "get_system_stats",
    "list_os_processes",
    "kill_os_process",
    "http_request",
    "get_environment",
    "archive_create",
    "archive_extract",
    "download_file",
    "run_shell",
    "run_script",
    "bridge_status",
    "bridge_logs",
    "undo_edit",
    "file_stat",
    "write_file",
    "delete_file",
    "create_directory",
    "delete_directory",
    "move_path",
    "copy_path",
];

const DB_PROFILE: &[&str] = &[
    "db_query",
    "read_file",
    "list_directory",
    "file_stat",
    "bridge_status",
];

const DESKTOP_PROFILE: &[&str] = &[
    "desktop",
    "open_path_or_url",
    "send_notification",
    "browser_list_tabs",
    "browser_open_cdp",
    "read_file",
    "list_directory",
];

fn in_profile(profile: &str, name: &str) -> bool {
    match profile {
        "coding" => CODING_PROFILE.contains(&name),
        "ops" => CODING_PROFILE.contains(&name) || OPS_EXTRA.contains(&name),
        "db" => DB_PROFILE.contains(&name),
        "desktop" => DESKTOP_PROFILE.contains(&name),
        "full" => true,
        _ => CODING_PROFILE.contains(&name),
    }
}

fn all_tools() -> Vec<ToolSpec> {
    vec![
        // Files & Directories
        spec("read_file", ToolRisk::Read, "Read a file (1-based offset/limit line range supported, returns total line count).", json!({
            "type": "object",
            "properties": {
                "path": { "type": "string" },
                "offset": { "type": "integer", "description": "1-based start line (default 1)" },
                "limit": { "type": "integer", "description": "Max lines to return" }
            },
            "required": ["path"]
        })),
        spec("read_files", ToolRisk::Read, "Batch-read multiple files in one call (shared 64 KB cap).", json!({
            "type": "object",
            "properties": {
                "paths": { "type": "array", "items": { "type": "string" } },
                "limit": { "type": "integer", "description": "Optional max lines per file" },
                "max_bytes_per_file": { "type": "integer", "description": "Optional byte cap per file" }
            },
            "required": ["paths"]
        })),
        spec("list_directory", ToolRisk::Read, "List directory entries in a compact flat format.", json!({
            "type": "object",
            "properties": {
                "path": { "type": "string", "default": "." },
                "max_entries": { "type": "integer", "default": 200 }
            }
        })),
        spec("file_stat", ToolRisk::Read, "Get file or directory metadata (size, type, readonly).", json!({
            "type": "object", "properties": { "path": { "type": "string" } }, "required": ["path"]
        })),
        spec("write_file", ToolRisk::Edit, "Overwrite a file with new content (saves undo snapshot).", json!({
            "type": "object", "properties": { "path": { "type": "string" }, "content": { "type": "string" } }, "required": ["path", "content"]
        })),
        spec("edit_file", ToolRisk::Edit, "Replace an exact text match inside a file (saves undo snapshot).", json!({
            "type": "object",
            "properties": { "path": { "type": "string" }, "target": { "type": "string" }, "replacement": { "type": "string" } },
            "required": ["path", "target", "replacement"]
        })),
        spec("apply_patch", ToolRisk::Edit, "Apply batch edits/creates/deletes across one or more files. Returns per-edit status (ok/not_found/error).", json!({
            "type": "object",
            "properties": {
                "dry_run": { "type": "boolean", "default": false },
                "edits": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "op": { "type": "string", "enum": ["edit", "create", "delete"], "default": "edit" },
                            "path": { "type": "string" },
                            "target": { "type": "string" },
                            "replacement": { "type": "string" },
                            "content": { "type": "string" }
                        },
                        "required": ["path"]
                    }
                }
            },
            "required": ["edits"]
        })),
        spec("undo_edit", ToolRisk::Edit, "Revert the most recent DCP edit to a file.", json!({
            "type": "object", "properties": { "path": { "type": "string" } }, "required": ["path"]
        })),
        spec("create_file", ToolRisk::Edit, "Create a new file (creates parent directories).", json!({
            "type": "object", "properties": { "path": { "type": "string" }, "content": { "type": "string" } }, "required": ["path", "content"]
        })),
        spec("delete_file", ToolRisk::Edit, "Delete a file.", json!({
            "type": "object", "properties": { "path": { "type": "string" } }, "required": ["path"]
        })),
        spec("create_directory", ToolRisk::Edit, "Create a directory recursively.", json!({
            "type": "object", "properties": { "path": { "type": "string" } }, "required": ["path"]
        })),
        spec("delete_directory", ToolRisk::System, "Delete a directory recursively.", json!({
            "type": "object", "properties": { "path": { "type": "string" } }, "required": ["path"]
        })),
        spec("move_path", ToolRisk::Edit, "Move or rename a file or directory.", json!({
            "type": "object", "properties": { "from": { "type": "string" }, "to": { "type": "string" } }, "required": ["from", "to"]
        })),
        spec("copy_path", ToolRisk::Edit, "Copy a file.", json!({
            "type": "object", "properties": { "from": { "type": "string" }, "to": { "type": "string" } }, "required": ["from", "to"]
        })),
        spec("glob_files", ToolRisk::Read, "Find files matching a glob pattern (skips node_modules/.git/dist/.next/logs/target by default).", json!({
            "type": "object",
            "properties": {
                "pattern": { "type": "string" },
                "path": { "type": "string", "default": "." },
                "max_results": { "type": "integer", "default": 100 }
            },
            "required": ["pattern"]
        })),
        spec("search_file", ToolRisk::Read, "Search text or regex across files with optional include glob (skips node_modules/.git/dist/logs).", json!({
            "type": "object",
            "properties": {
                "query": { "type": "string" },
                "path": { "type": "string", "default": "." },
                "include": { "type": "string", "description": "Optional filename glob filter e.g. *.js" },
                "is_regex": { "type": "boolean", "default": false },
                "case_sensitive": { "type": "boolean", "default": true },
                "max_results": { "type": "integer", "default": 50 }
            },
            "required": ["query"]
        })),
        spec("tail_log", ToolRisk::Read, "Read the last N lines of a file efficiently.", json!({
            "type": "object", "properties": { "path": { "type": "string" }, "lines": { "type": "integer", "default": 100 } }, "required": ["path"]
        })),
        spec("disk_usage", ToolRisk::Read, "Fast native folder size summary with top-level breakdown.", json!({
            "type": "object",
            "properties": {
                "path": { "type": "string", "default": "." },
                "max_depth": { "type": "integer" },
                "top_n": { "type": "integer", "default": 15 }
            }
        })),
        // Consolidated Git (flat schemas, no oneOf/anyOf)
        spec("git_read", ToolRisk::Read, "Read git state (status, branch, diff, staged_diff, show, log).", json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["status", "branch", "diff", "staged_diff", "show", "log"] },
                "path": { "type": "string", "description": "Optional path filter for diff/staged_diff/show" },
                "rev": { "type": "string", "default": "HEAD" },
                "limit": { "type": "integer", "default": 20 },
                "max_lines": { "type": "integer", "default": 300 }
            },
            "required": ["op"]
        })),
        spec("git_write", ToolRisk::Edit, "Mutate git state (add, commit, checkout, pull, push).", json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["add", "commit", "checkout", "pull", "push"] },
                "pathspec": { "type": "string", "default": "." },
                "message": { "type": "string" },
                "branch": { "type": "string" },
                "create": { "type": "boolean", "default": false }
            },
            "required": ["op"]
        })),
        // Shells & Execution
        spec("run_command", ToolRisk::System, "Execute a short command (or sequential `commands` batch) in the default OS shell. Output capped to last 200 lines / 16 KB. Use start_process for >30s tasks.", json!({
            "type": "object",
            "properties": {
                "command": { "type": "string" },
                "commands": { "type": "array", "items": { "type": "string" }, "description": "Optional batch of commands run sequentially" },
                "cwd": { "type": "string" },
                "timeout_secs": { "type": "integer" }
            }
        })),
        spec("run_shell", ToolRisk::System, "Execute a short command in an explicit shell (powershell, pwsh, cmd, bash, sh).", json!({
            "type": "object",
            "properties": {
                "shell": { "type": "string", "enum": ["powershell", "pwsh", "cmd", "bash", "sh"] },
                "command": { "type": "string" },
                "cwd": { "type": "string" },
                "timeout_secs": { "type": "integer" }
            },
            "required": ["shell", "command"]
        })),
        // System & Local HTTP
        spec("list_drives", ToolRisk::Read, "List drives/partitions/mount points with free/total space.", json!({ "type": "object", "properties": {} })),
        spec("get_system_stats", ToolRisk::Read, "CPU, RAM, hostname, OS, and uptime overview.", json!({ "type": "object", "properties": {} })),
        spec("list_os_processes", ToolRisk::Read, "List running OS processes (PID, name, memory MB).", json!({
            "type": "object", "properties": { "filter": { "type": "string" }, "limit": { "type": "integer", "default": 50 } }
        })),
        spec("kill_os_process", ToolRisk::System, "Terminate an OS process by PID.", json!({
            "type": "object", "properties": { "pid": { "type": "integer" } }, "required": ["pid"]
        })),
        spec("http_request", ToolRisk::Read, "Make an HTTP request to localhost / 127.0.0.1 only.", json!({
            "type": "object",
            "properties": {
                "url": { "type": "string" },
                "method": { "type": "string", "default": "GET" },
                "body": { "type": "string" }
            },
            "required": ["url"]
        })),
        spec("get_environment", ToolRisk::Read, "Safe runtime/OS metadata (no secret env values).", json!({ "type": "object", "properties": {} })),
        spec("get_project_context", ToolRisk::Read, "Load persisted cross-agent project notes.", json!({ "type": "object", "properties": {} })),
        spec("update_project_context", ToolRisk::Edit, "Update persisted cross-agent project notes.", json!({
            "type": "object", "properties": { "notes": { "type": "string" } }, "required": ["notes"]
        })),
        // Background Processes & Ports
        spec("start_process", ToolRisk::System, "Start a long-running background process and return immediately.", json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "command": { "type": "string" },
                "cwd": { "type": "string" },
                "restart": { "type": "boolean", "default": false }
            },
            "required": ["name", "command"]
        })),
        spec("list_processes", ToolRisk::Read, "List DCP-managed background processes.", json!({ "type": "object", "properties": {} })),
        spec("read_process_output", ToolRisk::Read, "Read stdout/stderr from a managed background process (capped to last 200 lines / 16 KB).", json!({
            "type": "object", "properties": { "name": { "type": "string" } }, "required": ["name"]
        })),
        spec("stop_process", ToolRisk::System, "Stop a managed background process.", json!({
            "type": "object", "properties": { "name": { "type": "string" } }, "required": ["name"]
        })),
        spec("list_listening_ports", ToolRisk::Read, "List open listening TCP ports across the host.", json!({ "type": "object", "properties": {} })),
        // Testing, Diagnostics & Toolchains
        spec("detect_toolchains", ToolRisk::Read, "Detect installed runtimes and CLIs (node, npm, pnpm, bun, rust, go, python, git, docker, etc.).", json!({ "type": "object", "properties": {} })),
        spec("run_tests", ToolRisk::System, "Auto-detect project type (Cargo/npm/pnpm/bun/go/pytest) and run tests.", json!({
            "type": "object", "properties": { "cwd": { "type": "string" } }
        })),
        spec("run_diagnostics", ToolRisk::Read, "Auto-detect project type and run checks (cargo check, tsc --noEmit, bun check, go vet, ruff).", json!({
            "type": "object", "properties": { "cwd": { "type": "string" } }
        })),
        // Binary, Transfers & Archives
        spec("read_file_binary_b64", ToolRisk::Read, "Read a small binary file as base64 (max 2 MiB).", json!({
            "type": "object", "properties": { "path": { "type": "string" } }, "required": ["path"]
        })),
        spec("download_file", ToolRisk::Edit, "Stream a URL directly to disk (http/https only, default cap 200 MiB).", json!({
            "type": "object",
            "properties": {
                "url": { "type": "string" },
                "dest": { "type": "string" },
                "max_mb": { "type": "integer", "default": 200 }
            },
            "required": ["url", "dest"]
        })),
        spec("archive_create", ToolRisk::Edit, "Create a .zip or .tar.gz archive from a file or folder.", json!({
            "type": "object", "properties": { "source": { "type": "string" }, "output": { "type": "string" } }, "required": ["source", "output"]
        })),
        spec("archive_extract", ToolRisk::Edit, "Extract a .zip, .tar, or .tar.gz archive.", json!({
            "type": "object", "properties": { "archive": { "type": "string" }, "dest": { "type": "string", "default": "." } }, "required": ["archive"]
        })),
        // Consolidated Docker / Podman
        spec("docker", ToolRisk::System, "Manage Docker or Podman containers (ps, logs, restart).", json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["ps", "logs", "restart"] },
                "container": { "type": "string" },
                "all": { "type": "boolean", "default": false },
                "tail": { "type": "integer", "default": 100 },
                "max_lines": { "type": "integer", "default": 200 }
            },
            "required": ["op"]
        })),
        // Consolidated Network Diagnostics
        spec("net", ToolRisk::Read, "Network diagnostics (ping, dns, public_ip).", json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["ping", "dns", "public_ip"] },
                "host": { "type": "string" },
                "count": { "type": "integer", "default": 4 }
            },
            "required": ["op"]
        })),
        // Consolidated Databases
        spec("db_query", ToolRisk::System, "Query SQLite, Postgres, or Redis.", json!({
            "type": "object",
            "properties": {
                "engine": { "type": "string", "enum": ["sqlite", "postgres", "redis"] },
                "path": { "type": "string", "description": "SQLite database path" },
                "dsn": { "type": "string", "description": "Postgres DSN" },
                "url": { "type": "string", "description": "Optional Redis URL" },
                "query": { "type": "string", "description": "SQL statement or Redis command" }
            },
            "required": ["engine", "query"]
        })),
        // Consolidated Desktop Automation
        spec("desktop", ToolRisk::System, "Desktop GUI actions (screenshot, mouse, type_text, hotkey, get_clipboard, set_clipboard).", json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["screenshot", "mouse", "type_text", "hotkey", "get_clipboard", "set_clipboard"] },
                "action": { "type": "string", "enum": ["move", "click", "right_click", "double_click"] },
                "x": { "type": "integer" },
                "y": { "type": "integer" },
                "text": { "type": "string" },
                "keys": { "type": "string" },
                "include_base64": { "type": "boolean", "default": false }
            },
            "required": ["op"]
        })),
        // Browser, Services & Self-Management
        spec("open_path_or_url", ToolRisk::System, "Open a website URL, file, or app in the default browser / OS handler.", json!({
            "type": "object", "properties": { "target": { "type": "string" } }, "required": ["target"]
        })),
        spec("send_notification", ToolRisk::System, "Show a native OS desktop notification.", json!({
            "type": "object", "properties": { "title": { "type": "string", "default": "DCP" }, "message": { "type": "string" } }, "required": ["message"]
        })),
        spec("service_status", ToolRisk::Read, "Inspect a systemd, OpenRC, or Windows service status.", json!({
            "type": "object", "properties": { "name": { "type": "string" } }, "required": ["name"]
        })),
        spec("run_script", ToolRisk::System, "Run an inline script (py, js, ps1, sh) and return output.", json!({
            "type": "object",
            "properties": { "lang": { "type": "string", "enum": ["py", "js", "ps1", "sh"] }, "code": { "type": "string" }, "cwd": { "type": "string" } },
            "required": ["lang", "code"]
        })),
        spec("browser_list_tabs", ToolRisk::Read, "List tabs from a Chrome/Edge CDP debug port (default 9222).", json!({
            "type": "object", "properties": { "cdp_port": { "type": "integer", "default": 9222 } }
        })),
        spec("browser_open_cdp", ToolRisk::System, "Open a URL as a new tab in a Chrome/Edge CDP browser.", json!({
            "type": "object", "properties": { "url": { "type": "string" }, "cdp_port": { "type": "integer", "default": 9222 } }, "required": ["url"]
        })),
        spec("bridge_status", ToolRisk::Read, "Inspect DCP runtime metadata, active profile, route scope, and policy mode.", json!({ "type": "object", "properties": {} })),
        spec("bridge_logs", ToolRisk::Read, "Read recent DCP audit log entries.", json!({
            "type": "object", "properties": { "limit": { "type": "integer", "default": 30 } }
        })),
    ]
}

pub fn list_tools(ctx: &ToolContext) -> Vec<Value> {
    let profile = if ctx.profile.is_empty() {
        "coding"
    } else {
        ctx.profile.as_str()
    };
    let use_allowlist = !ctx.allowed_tools.is_empty();

    all_tools()
        .into_iter()
        .filter(|t| {
            if ctx.blocked_tools.iter().any(|b| b == t.name) {
                return false;
            }
            if use_allowlist {
                if !ctx.allowed_tools.iter().any(|a| a == t.name) {
                    return false;
                }
            } else if !in_profile(profile, t.name) {
                return false;
            }
            if ctx.read_only && t.risk != ToolRisk::Read {
                return false;
            }
            true
        })
        .map(|t| t.def)
        .collect()
}

pub async fn call_tool(ctx: &ToolContext, name: &str, args: &Value) -> Result<Value> {
    if ctx.blocked_tools.iter().any(|b| b == name) {
        return Err(anyhow!("tool '{name}' is blocked by policy"));
    }

    let text = match name {
        "read_file" => read_file_range(ctx, args).await?,
        "read_files" => read_files_batch(ctx, args).await?,
        "list_directory" => {
            let p = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
            let max_entries = args.get("max_entries").and_then(|v| v.as_u64()).unwrap_or(200).min(1000) as usize;
            let abs = ctx.scope.resolve(p)?;
            let mut entries = Vec::new();
            let mut rd = tokio::fs::read_dir(&abs).await?;
            let mut total = 0usize;
            while let Some(ent) = rd.next_entry().await? {
                total += 1;
                if entries.len() >= max_entries {
                    continue;
                }
                let meta = ent.metadata().await.ok();
                let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
                let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
                let fname = ent.file_name().to_string_lossy().to_string();
                if is_dir {
                    entries.push(format!("d {fname}/"));
                } else {
                    entries.push(format!("f {fname} ({})", fmt_bytes(size)));
                }
            }
            entries.sort();
            if total > max_entries {
                entries.push(format!("...[{total} total entries, showing first {max_entries}]"));
            }
            entries.join("\n")
        }
        "file_stat" => {
            let p = req_str(args, "path")?;
            let abs = ctx.scope.resolve(p)?;
            let meta = tokio::fs::metadata(&abs).await?;
            serde_json::to_string(&json!({
                "path": abs.display().to_string(),
                "is_dir": meta.is_dir(),
                "is_file": meta.is_file(),
                "size": meta.len(),
                "readonly": meta.permissions().readonly(),
            }))?
        }
        "write_file" => {
            ensure_writable(ctx)?;
            let p = req_str(args, "path")?;
            let content = req_str(args, "content")?;
            let abs = ctx.scope.resolve(p)?;
            check_sensitive(p, ctx.sensitive_mode)?;
            save_undo(ctx, &abs).await;
            if let Some(parent) = abs.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            tokio::fs::write(&abs, content).await?;
            format!("Wrote {} bytes to {}", content.len(), abs.display())
        }
        "edit_file" => {
            ensure_writable(ctx)?;
            let p = req_str(args, "path")?;
            let target = req_str(args, "target")?;
            let replacement = req_str(args, "replacement")?;
            let abs = ctx.scope.resolve(p)?;
            check_sensitive(p, ctx.sensitive_mode)?;
            let raw = tokio::fs::read_to_string(&abs).await?;
            if !raw.contains(target) {
                return Err(anyhow!("target text not found in {p}"));
            }
            save_undo(ctx, &abs).await;
            let updated = raw.replacen(target, replacement, 1);
            tokio::fs::write(&abs, &updated).await?;
            format!("Updated {}", abs.display())
        }
        "apply_patch" => apply_patch_batch(ctx, args).await?,
        "undo_edit" => {
            ensure_writable(ctx)?;
            let p = req_str(args, "path")?;
            let abs = ctx.scope.resolve(p)?;
            let snap = undo_path(ctx, &abs);
            if !snap.exists() {
                return Err(anyhow!("no undo snapshot found for {p}"));
            }
            let prev = tokio::fs::read(&snap).await?;
            tokio::fs::write(&abs, &prev).await?;
            let _ = tokio::fs::remove_file(&snap).await;
            format!("Reverted {}", abs.display())
        }
        "create_file" => {
            ensure_writable(ctx)?;
            let p = req_str(args, "path")?;
            let content = req_str(args, "content")?;
            let abs = ctx.scope.resolve(p)?;
            if abs.exists() {
                return Err(anyhow!("file already exists: {p}"));
            }
            if let Some(parent) = abs.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            tokio::fs::write(&abs, content).await?;
            format!("Created {}", abs.display())
        }
        "delete_file" => {
            ensure_writable(ctx)?;
            let p = req_str(args, "path")?;
            if is_protected_delete(p, ctx.sensitive_mode) {
                return Err(anyhow!("protected path cannot be deleted in strict mode: {p}"));
            }
            let abs = ctx.scope.resolve(p)?;
            tokio::fs::remove_file(&abs).await?;
            format!("Deleted {}", abs.display())
        }
        "create_directory" => {
            ensure_writable(ctx)?;
            let p = req_str(args, "path")?;
            let abs = ctx.scope.resolve(p)?;
            tokio::fs::create_dir_all(&abs).await?;
            format!("Created directory {}", abs.display())
        }
        "delete_directory" => {
            ensure_writable(ctx)?;
            let p = req_str(args, "path")?;
            if is_protected_delete(p, ctx.sensitive_mode) {
                return Err(anyhow!("protected directory cannot be deleted in strict mode: {p}"));
            }
            let abs = ctx.scope.resolve(p)?;
            tokio::fs::remove_dir_all(&abs).await?;
            format!("Deleted directory {}", abs.display())
        }
        "move_path" => {
            ensure_writable(ctx)?;
            let from = ctx.scope.resolve(req_str(args, "from")?)?;
            let to = ctx.scope.resolve(req_str(args, "to")?)?;
            if let Some(parent) = to.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            tokio::fs::rename(&from, &to).await?;
            format!("Moved {} -> {}", from.display(), to.display())
        }
        "copy_path" => {
            ensure_writable(ctx)?;
            let from = ctx.scope.resolve(req_str(args, "from")?)?;
            let to = ctx.scope.resolve(req_str(args, "to")?)?;
            if let Some(parent) = to.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            let n = tokio::fs::copy(&from, &to).await?;
            format!("Copied {n} bytes -> {}", to.display())
        }
        "glob_files" => {
            let pattern = req_str(args, "pattern")?;
            let base_arg = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
            let max_results = args.get("max_results").and_then(|v| v.as_u64()).unwrap_or(100).min(500) as usize;
            let base = ctx.scope.resolve(base_arg)?;
            let matcher = Glob::new(pattern)?.compile_matcher();
            let mut hits = Vec::new();
            let mut truncated = false;
            for entry in WalkBuilder::new(&base).max_depth(Some(8)).build().flatten() {
                if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                    continue;
                }
                let rel = entry.path().strip_prefix(&base).unwrap_or(entry.path());
                let rel_s = rel.to_string_lossy().replace('\\', "/");
                if should_default_ignore(&rel_s) {
                    continue;
                }
                if ctx.sensitive_mode == SensitiveMode::Strict && is_sensitive_path(&rel_s) {
                    continue;
                }
                if matcher.is_match(rel) || matcher.is_match(&rel_s) {
                    if hits.len() >= max_results {
                        truncated = true;
                        break;
                    }
                    hits.push(rel_s);
                }
            }
            if truncated {
                hits.push(format!("...[truncated at {max_results} results]"));
            }
            hits.join("\n")
        }
        "search_file" => search_files(ctx, args)?,
        "tail_log" => {
            let p = req_str(args, "path")?;
            let n = args.get("lines").and_then(|v| v.as_u64()).unwrap_or(100).min(500) as usize;
            let abs = ctx.scope.resolve(p)?;
            check_sensitive(p, ctx.sensitive_mode)?;
            let raw = tokio::fs::read_to_string(&abs).await?;
            let out = cap_tail_output(&raw, n, MAX_CMD_BYTES);
            if ctx.sensitive_mode == SensitiveMode::Strict {
                redact_secrets(&out)
            } else {
                out
            }
        }
        "disk_usage" => {
            let p = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
            let max_depth = args.get("max_depth").and_then(|v| v.as_u64()).map(|d| d as usize);
            let top_n = args.get("top_n").and_then(|v| v.as_u64()).unwrap_or(15).min(100) as usize;
            let base = ctx.scope.resolve(p)?;
            let mut total: u64 = 0;
            let mut files: u64 = 0;
            let mut children: std::collections::HashMap<String, (u64, u64)> =
                std::collections::HashMap::new();

            let mut walker = WalkBuilder::new(&base);
            walker.hidden(false).ignore(false).git_ignore(false).git_global(false);
            if let Some(d) = max_depth {
                walker.max_depth(Some(d));
            }
            for entry in walker.build().flatten() {
                if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                    continue;
                }
                let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
                total += sz;
                files += 1;
                if let Ok(rel) = entry.path().strip_prefix(&base) {
                    if let Some(first) = rel.components().next() {
                        let key = first.as_os_str().to_string_lossy().to_string();
                        let e = children.entry(key).or_insert((0, 0));
                        e.0 += sz;
                        e.1 += 1;
                    }
                }
            }

            let mut top: Vec<(String, u64, u64)> = children
                .into_iter()
                .map(|(k, (b, f))| (k, b, f))
                .collect();
            top.sort_by(|a, b| b.1.cmp(&a.1));
            top.truncate(top_n);
            let top_json: Vec<Value> = top
                .into_iter()
                .map(|(name, bytes, count)| {
                    json!({
                        "name": name,
                        "bytes": bytes,
                        "mb": ((bytes as f64) / (1024.0 * 1024.0) * 10.0).round() / 10.0,
                        "gb": ((bytes as f64) / (1024.0 * 1024.0 * 1024.0) * 100.0).round() / 100.0,
                        "files": count,
                    })
                })
                .collect();

            serde_json::to_string_pretty(&json!({
                "path": base.display().to_string(),
                "files": files,
                "total_bytes": total,
                "total_mb": ((total as f64) / (1024.0 * 1024.0) * 10.0).round() / 10.0,
                "total_gb": ((total as f64) / (1024.0 * 1024.0 * 1024.0) * 100.0).round() / 100.0,
                "top_children": top_json,
            }))?
        }
        // Consolidated Git
        "git_read" => dispatch_git_read(ctx, args).await?,
        "git_write" => dispatch_git_write(ctx, args).await?,
        // Legacy Git aliases
        "git_status" => dispatch_git_read(ctx, &json!({ "op": "status" })).await?,
        "git_branch" => dispatch_git_read(ctx, &json!({ "op": "branch" })).await?,
        "git_diff" => dispatch_git_read(ctx, &with_op(args, "diff")).await?,
        "git_staged_diff" => dispatch_git_read(ctx, &with_op(args, "staged_diff")).await?,
        "git_show" => dispatch_git_read(ctx, &with_op(args, "show")).await?,
        "git_log" => dispatch_git_read(ctx, &with_op(args, "log")).await?,
        "git_add" => dispatch_git_write(ctx, &with_op(args, "add")).await?,
        "git_commit" => dispatch_git_write(ctx, &with_op(args, "commit")).await?,
        "git_checkout" => dispatch_git_write(ctx, &with_op(args, "checkout")).await?,
        "git_pull" => dispatch_git_write(ctx, &json!({ "op": "pull" })).await?,
        "git_push" => dispatch_git_write(ctx, &json!({ "op": "push" })).await?,
        // Execution & Explicit Shells
        "run_command" => {
            ensure_writable(ctx)?;
            let cwd = if let Some(c) = args.get("cwd").and_then(|v| v.as_str()) {
                ctx.scope.resolve(c)?
            } else {
                ctx.scope.base_dir().to_path_buf()
            };
            let timeout = args.get("timeout_secs").and_then(|v| v.as_u64()).unwrap_or(DEFAULT_CMD_TIMEOUT_SECS).min(600);
            if let Some(batch) = args.get("commands").and_then(|v| v.as_array()) {
                let mut out_parts = Vec::new();
                for item in batch {
                    let Some(cmd) = item.as_str() else { continue };
                    let check = classify_command(cmd, ctx.sensitive_mode);
                    if check.risk == CommandRisk::Block {
                        return Err(anyhow!(check.reason.unwrap_or_else(|| "command blocked".into())));
                    }
                    let res = run_shell_in(&cwd, cmd, timeout, ctx.sensitive_mode).await?;
                    out_parts.push(format!("$ {cmd}\n{res}"));
                    if res.starts_with("exit=") && !res.starts_with("exit=0") {
                        break;
                    }
                }
                cap_tail_output(&out_parts.join("\n\n"), MAX_CMD_LINES, MAX_CMD_BYTES)
            } else {
                let cmd = req_str(args, "command")?;
                let check = classify_command(cmd, ctx.sensitive_mode);
                if check.risk == CommandRisk::Block {
                    return Err(anyhow!(check.reason.unwrap_or_else(|| "command blocked".into())));
                }
                run_shell_in(&cwd, cmd, timeout, ctx.sensitive_mode).await?
            }
        }
        "run_shell" => {
            ensure_writable(ctx)?;
            let shell = req_str(args, "shell")?;
            let cmd = req_str(args, "command")?;
            let check = classify_command(cmd, ctx.sensitive_mode);
            if check.risk == CommandRisk::Block {
                return Err(anyhow!(check.reason.unwrap_or_else(|| "command blocked".into())));
            }
            let cwd = if let Some(c) = args.get("cwd").and_then(|v| v.as_str()) {
                ctx.scope.resolve(c)?
            } else {
                ctx.scope.base_dir().to_path_buf()
            };
            let timeout = args.get("timeout_secs").and_then(|v| v.as_u64()).unwrap_or(DEFAULT_CMD_TIMEOUT_SECS).min(600);
            run_explicit_shell(&cwd, shell, cmd, timeout, ctx.sensitive_mode).await?
        }
        // System & Local HTTP
        "list_drives" => {
            let disks = Disks::new_with_refreshed_list();
            let list: Vec<Value> = disks
                .iter()
                .map(|d| json!({
                    "mount": d.mount_point().display().to_string(),
                    "name": d.name().to_string_lossy(),
                    "fs": d.file_system().to_string_lossy(),
                    "total_bytes": d.total_space(),
                    "available_bytes": d.available_space(),
                }))
                .collect();
            serde_json::to_string(&list)?
        }
        "get_system_stats" => {
            let mut sys = System::new_all();
            sys.refresh_all();
            serde_json::to_string(&json!({
                "os": System::long_os_version(),
                "hostname": System::host_name(),
                "arch": std::env::consts::ARCH,
                "uptime_secs": System::uptime(),
                "total_memory_bytes": sys.total_memory(),
                "used_memory_bytes": sys.used_memory(),
                "cpu_count": sys.cpus().len(),
            }))?
        }
        "list_os_processes" => {
            let filter = args.get("filter").and_then(|v| v.as_str()).map(|s| s.to_lowercase());
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(50) as usize;
            let mut sys = System::new_all();
            sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
            let mut list: Vec<Value> = sys
                .processes()
                .values()
                .filter(|p| match &filter {
                    Some(f) => p.name().to_string_lossy().to_lowercase().contains(f),
                    None => true,
                })
                .take(limit)
                .map(|p| json!({
                    "pid": p.pid().as_u32(),
                    "name": p.name().to_string_lossy(),
                    "mem_mb": ((p.memory() as f64) / (1024.0 * 1024.0) * 10.0).round() / 10.0,
                }))
                .collect();
            list.sort_by(|a, b| {
                b["mem_mb"].as_f64().unwrap_or(0.0).partial_cmp(&a["mem_mb"].as_f64().unwrap_or(0.0)).unwrap_or(std::cmp::Ordering::Equal)
            });
            serde_json::to_string(&list)?
        }
        "kill_os_process" => {
            ensure_writable(ctx)?;
            let pid_u32 = args.get("pid").and_then(|v| v.as_u64()).ok_or_else(|| anyhow!("missing integer 'pid'"))? as u32;
            let mut sys = System::new_all();
            sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[Pid::from_u32(pid_u32)]), true);
            let proc = sys.process(Pid::from_u32(pid_u32)).ok_or_else(|| anyhow!("process {pid_u32} not found"))?;
            let killed = proc.kill();
            format!("kill pid={pid_u32} ok={killed}")
        }
        "http_request" => {
            let url = req_str(args, "url")?;
            let lower = url.to_lowercase();
            if !(lower.starts_with("http://127.0.0.1")
                || lower.starts_with("http://localhost")
                || lower.starts_with("https://127.0.0.1")
                || lower.starts_with("https://localhost"))
            {
                return Err(anyhow!("http_request is restricted to localhost / 127.0.0.1"));
            }
            let method = args.get("method").and_then(|v| v.as_str()).unwrap_or("GET").to_uppercase();
            let client = reqwest::Client::builder().timeout(Duration::from_secs(20)).build()?;
            let mut req = match method.as_str() {
                "POST" => client.post(url),
                "PUT" => client.put(url),
                "DELETE" => client.delete(url),
                _ => client.get(url),
            };
            if let Some(body) = args.get("body").and_then(|v| v.as_str()) {
                req = req.body(body.to_string());
            }
            let resp = req.send().await?;
            let status = resp.status();
            let body = resp.text().await?;
            let (bounded, _) = truncate_utf8(&body, MAX_READ_BYTES);
            format!("HTTP {status}\n{bounded}")
        }
        "get_environment" => serde_json::to_string(&json!({
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "hostname": System::host_name(),
            "base_dir": ctx.scope.base_dir().display().to_string(),
            "scope": ctx.scope.slug().unwrap_or("global"),
            "profile": ctx.profile,
            "sensitive_mode": ctx.sensitive_mode,
            "read_only": ctx.read_only,
            "auto_accept": true,
        }))?,
        "get_project_context" => {
            let p = context_file_path(ctx);
            tokio::fs::read_to_string(&p).await.unwrap_or_default()
        }
        "update_project_context" => {
            ensure_writable(ctx)?;
            let notes = req_str(args, "notes")?;
            let p = context_file_path(ctx);
            if let Some(parent) = p.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            tokio::fs::write(&p, notes).await?;
            "Project context saved.".to_string()
        }
        // Background Processes & Ports
        "start_process" => { ensure_writable(ctx)?; extra::start_process(ctx, args).await? }
        "list_processes" => extra::list_processes().await?,
        "read_process_output" => extra::read_process_output(ctx, args).await?,
        "stop_process" => { ensure_writable(ctx)?; extra::stop_process(args).await? }
        "list_listening_ports" => extra::list_listening_ports().await?,
        // Testing, Diagnostics & Toolchains
        "detect_toolchains" => extra::detect_toolchains().await?,
        "run_tests" => { ensure_writable(ctx)?; extra::run_project_cmd(ctx, args, "tests").await? }
        "run_diagnostics" => extra::run_project_cmd(ctx, args, "diagnostics").await?,
        // Binary, Transfers & Archives
        "read_file_binary_b64" => extra::read_file_binary_b64(ctx, args).await?,
        "download_file" => { ensure_writable(ctx)?; extra::download_file(ctx, args).await? }
        "archive_create" => { ensure_writable(ctx)?; extra::archive_create(ctx, args).await? }
        "archive_extract" => { ensure_writable(ctx)?; extra::archive_extract(ctx, args).await? }
        // Consolidated Docker
        "docker" => dispatch_docker(ctx, args).await?,
        // Legacy Docker aliases
        "docker_ps" => extra2::docker_ps(args).await?,
        "docker_logs" => extra2::docker_logs(ctx, args).await?,
        "docker_restart" => { ensure_writable(ctx)?; extra2::docker_restart(args).await? }
        // Consolidated Network
        "net" => dispatch_net(args).await?,
        // Legacy Network aliases
        "ping_host" => extra2::ping_host(args).await?,
        "dns_lookup" => extra2::dns_lookup(args).await?,
        "public_ip" => extra2::public_ip().await?,
        // Consolidated DB
        "db_query" => dispatch_db(ctx, args).await?,
        // Legacy DB aliases
        "sqlite_query" => extra2::sqlite_query(ctx, args).await?,
        "postgres_query" => extra2::postgres_query(args).await?,
        "redis_cmd" => extra2::redis_cmd(args).await?,
        // Consolidated Desktop
        "desktop" => dispatch_desktop(ctx, args).await?,
        // Legacy Desktop aliases
        "get_clipboard" => extra::get_clipboard().await?,
        "set_clipboard" => { ensure_writable(ctx)?; extra::set_clipboard(args).await? }
        "take_screenshot" => extra::take_screenshot(ctx, args).await?,
        "mouse_action" => { ensure_writable(ctx)?; extra::mouse_action(args).await? }
        "type_text" => { ensure_writable(ctx)?; extra2::type_text(args).await? }
        "send_hotkey" => { ensure_writable(ctx)?; extra2::send_hotkey(args).await? }
        // Misc Desktop, Browser, Services & Self-Management
        "open_path_or_url" => { ensure_writable(ctx)?; extra::open_path_or_url(args).await? }
        "send_notification" => extra::send_notification(args).await?,
        "service_status" => extra::service_status(args).await?,
        "run_script" => { ensure_writable(ctx)?; extra2::run_script(ctx, args).await? }
        "browser_list_tabs" => extra2::browser_list_tabs(args).await?,
        "browser_open_cdp" => extra2::browser_open_cdp(args).await?,
        "bridge_status" => extra::bridge_status(ctx).await?,
        "bridge_logs" => extra::bridge_logs(ctx, args).await?,
        _ => return Err(anyhow!("unknown tool: {name}")),
    };

    Ok(json!({ "content": [{ "type": "text", "text": text }] }))
}

// ── File Helpers ────────────────────────────────────────────────────────────

async fn read_file_range(ctx: &ToolContext, args: &Value) -> Result<String> {
    let p = req_str(args, "path")?;
    let abs = ctx.scope.resolve(p)?;
    check_sensitive(p, ctx.sensitive_mode)?;
    let raw = tokio::fs::read_to_string(&abs).await?;
    let out = slice_lines(&raw, args.get("offset").and_then(|v| v.as_u64()), args.get("limit").and_then(|v| v.as_u64()), MAX_READ_BYTES);
    Ok(if ctx.sensitive_mode == SensitiveMode::Strict {
        redact_secrets(&out)
    } else {
        out
    })
}

async fn read_files_batch(ctx: &ToolContext, args: &Value) -> Result<String> {
    let paths = args
        .get("paths")
        .and_then(|v| v.as_array())
        .ok_or_else(|| anyhow!("missing 'paths' array"))?;
    let limit = args.get("limit").and_then(|v| v.as_u64());
    let per_file = args
        .get("max_bytes_per_file")
        .and_then(|v| v.as_u64())
        .map(|n| n as usize)
        .unwrap_or(16 * 1024)
        .min(MAX_BATCH_BYTES);

    let mut remaining = MAX_BATCH_BYTES;
    let mut parts = Vec::new();
    for item in paths {
        let Some(p) = item.as_str() else { continue };
        if remaining == 0 {
            parts.push(format!("=== {p} ===\n[skipped: combined 64 KB cap reached]"));
            continue;
        }
        let abs = match ctx.scope.resolve(p) {
            Ok(a) => a,
            Err(e) => {
                parts.push(format!("=== {p} ===\n[error: {e}]"));
                continue;
            }
        };
        if let Err(e) = check_sensitive(p, ctx.sensitive_mode) {
            parts.push(format!("=== {p} ===\n[error: {e}]"));
            continue;
        }
        match tokio::fs::read_to_string(&abs).await {
            Ok(raw) => {
                let cap = per_file.min(remaining);
                let out = slice_lines(&raw, None, limit, cap);
                remaining = remaining.saturating_sub(out.len());
                let safe = if ctx.sensitive_mode == SensitiveMode::Strict {
                    redact_secrets(&out)
                } else {
                    out
                };
                parts.push(format!("=== {p} ===\n{safe}"));
            }
            Err(e) => parts.push(format!("=== {p} ===\n[error: {e}]")),
        }
    }
    Ok(parts.join("\n\n"))
}

fn slice_lines(raw: &str, offset: Option<u64>, limit: Option<u64>, max_bytes: usize) -> String {
    let lines: Vec<&str> = raw.lines().collect();
    let total = lines.len();
    if total == 0 {
        return "[empty file]".to_string();
    }
    let start_idx = offset.unwrap_or(1).max(1) as usize - 1;
    if start_idx >= total {
        return format!("[offset {} past end of file ({total} lines)]", start_idx + 1);
    }
    let end_idx = match limit {
        Some(lim) => (start_idx + (lim.max(1) as usize)).min(total),
        None => total,
    };
    let slice = lines[start_idx..end_idx].join("\n");
    let (bounded, truncated) = truncate_utf8(&slice, max_bytes);
    let shown_lines = bounded.lines().count();
    let shown_end = (start_idx + shown_lines).min(total);
    let mut header = format!("[lines {}-{shown_end} of {total}", start_idx + 1);
    if truncated {
        header.push_str(&format!(", truncated at {} bytes", max_bytes));
    }
    header.push(']');
    format!("{header}\n{bounded}")
}

async fn apply_patch_batch(ctx: &ToolContext, args: &Value) -> Result<String> {
    ensure_writable(ctx)?;
    let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false);
    let edits = args
        .get("edits")
        .and_then(|v| v.as_array())
        .ok_or_else(|| anyhow!("missing 'edits' array"))?;

    let mut results = Vec::with_capacity(edits.len());
    for (idx, ed) in edits.iter().enumerate() {
        let op = ed.get("op").and_then(|v| v.as_str()).unwrap_or("edit");
        let p = match ed.get("path").and_then(|v| v.as_str()) {
            Some(s) => s,
            None => {
                results.push(json!({ "index": idx, "op": op, "status": "error", "detail": "missing path" }));
                continue;
            }
        };
        let abs = match ctx.scope.resolve(p) {
            Ok(a) => a,
            Err(e) => {
                results.push(json!({ "index": idx, "path": p, "op": op, "status": "error", "detail": e.to_string() }));
                continue;
            }
        };
        if let Err(e) = check_sensitive(p, ctx.sensitive_mode) {
            results.push(json!({ "index": idx, "path": p, "op": op, "status": "error", "detail": e.to_string() }));
            continue;
        }
        match op {
            "create" => {
                let content = ed.get("content").and_then(|v| v.as_str()).unwrap_or("");
                if abs.exists() {
                    results.push(json!({ "index": idx, "path": p, "op": op, "status": "error", "detail": "file already exists" }));
                    continue;
                }
                if !dry_run {
                    if let Some(parent) = abs.parent() {
                        let _ = tokio::fs::create_dir_all(parent).await;
                    }
                    if let Err(e) = tokio::fs::write(&abs, content).await {
                        results.push(json!({ "index": idx, "path": p, "op": op, "status": "error", "detail": e.to_string() }));
                        continue;
                    }
                }
                results.push(json!({ "index": idx, "path": p, "op": op, "status": "ok" }));
            }
            "delete" => {
                if is_protected_delete(p, ctx.sensitive_mode) {
                    results.push(json!({ "index": idx, "path": p, "op": op, "status": "error", "detail": "protected path in strict mode" }));
                    continue;
                }
                if !abs.exists() {
                    results.push(json!({ "index": idx, "path": p, "op": op, "status": "not_found" }));
                    continue;
                }
                if !dry_run {
                    if let Err(e) = tokio::fs::remove_file(&abs).await {
                        results.push(json!({ "index": idx, "path": p, "op": op, "status": "error", "detail": e.to_string() }));
                        continue;
                    }
                }
                results.push(json!({ "index": idx, "path": p, "op": op, "status": "ok" }));
            }
            _ => {
                let target = match ed.get("target").and_then(|v| v.as_str()) {
                    Some(s) => s,
                    None => {
                        results.push(json!({ "index": idx, "path": p, "op": "edit", "status": "error", "detail": "missing target" }));
                        continue;
                    }
                };
                let replacement = ed.get("replacement").and_then(|v| v.as_str()).unwrap_or("");
                let raw = match tokio::fs::read_to_string(&abs).await {
                    Ok(r) => r,
                    Err(e) => {
                        results.push(json!({ "index": idx, "path": p, "op": "edit", "status": "error", "detail": e.to_string() }));
                        continue;
                    }
                };
                let Some(pos) = raw.find(target) else {
                    results.push(json!({ "index": idx, "path": p, "op": "edit", "status": "not_found" }));
                    continue;
                };
                let line = raw[..pos].bytes().filter(|&b| b == b'\n').count() + 1;
                if !dry_run {
                    save_undo(ctx, &abs).await;
                    let updated = raw.replacen(target, replacement, 1);
                    if let Err(e) = tokio::fs::write(&abs, &updated).await {
                        results.push(json!({ "index": idx, "path": p, "op": "edit", "status": "error", "detail": e.to_string() }));
                        continue;
                    }
                }
                results.push(json!({ "index": idx, "path": p, "op": "edit", "status": "ok", "line": line }));
            }
        }
    }
    Ok(serde_json::to_string(&json!({ "dry_run": dry_run, "results": results }))?)
}

fn search_files(ctx: &ToolContext, args: &Value) -> Result<String> {
    let query = req_str(args, "query")?;
    let base_arg = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
    let include = args.get("include").and_then(|v| v.as_str());
    let is_regex = args.get("is_regex").and_then(|v| v.as_bool()).unwrap_or(false);
    let case_sensitive = args.get("case_sensitive").and_then(|v| v.as_bool()).unwrap_or(true);
    let max_results = args.get("max_results").and_then(|v| v.as_u64()).unwrap_or(50).min(500) as usize;
    let base = ctx.scope.resolve(base_arg)?;

    let include_matcher = match include {
        Some(pat) if !pat.trim().is_empty() => Some(Glob::new(pat)?.compile_matcher()),
        _ => None,
    };
    let regex = if is_regex {
        Some(RegexBuilder::new(query).case_insensitive(!case_sensitive).build()?)
    } else {
        None
    };
    let query_lower = query.to_lowercase();

    let mut matches = Vec::new();
    let mut truncated = false;
    for entry in WalkBuilder::new(&base).max_depth(Some(8)).build().flatten() {
        if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        let rel = entry.path().strip_prefix(&base).unwrap_or(entry.path());
        let rel_s = rel.to_string_lossy().replace('\\', "/");
        if should_default_ignore(&rel_s) {
            continue;
        }
        if let Some(m) = &include_matcher {
            let fname = entry.path().file_name().unwrap_or_default();
            if !m.is_match(rel) && !m.is_match(&rel_s) && !m.is_match(fname) {
                continue;
            }
        }
        if ctx.sensitive_mode == SensitiveMode::Strict && is_sensitive_path(&rel_s) {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(entry.path()) else {
            continue;
        };
        for (i, line) in content.lines().enumerate() {
            let hit = if let Some(re) = &regex {
                re.is_match(line)
            } else if case_sensitive {
                line.contains(query)
            } else {
                line.to_lowercase().contains(&query_lower)
            };
            if hit {
                if matches.len() >= max_results {
                    truncated = true;
                    break;
                }
                let snippet = if ctx.sensitive_mode == SensitiveMode::Strict {
                    redact_secrets(line)
                } else {
                    line.to_string()
                };
                matches.push(format!("{rel_s}:{}: {}", i + 1, snippet));
            }
        }
        if truncated {
            break;
        }
    }
    if truncated {
        matches.push(format!("...[truncated at {max_results} matches]"));
    }
    if matches.is_empty() {
        Ok("No matches found.".to_string())
    } else {
        Ok(matches.join("\n"))
    }
}

fn should_default_ignore(rel_path: &str) -> bool {
    rel_path
        .split('/')
        .any(|seg| DEFAULT_IGNORES.iter().any(|ign| seg == *ign))
}

// ── Consolidated Dispatchers ────────────────────────────────────────────────

async fn dispatch_git_read(ctx: &ToolContext, args: &Value) -> Result<String> {
    let op = req_str(args, "op")?;
    let max_lines = args.get("max_lines").and_then(|v| v.as_u64()).unwrap_or(MAX_DIFF_LINES as u64).min(2000) as usize;
    let path_arg = args.get("path").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty());
    let path_suffix = path_arg.map(|p| format!(" -- {p}")).unwrap_or_default();

    let out = match op {
        "status" => run_shell_in(ctx.scope.base_dir(), "git status -sb", 20, ctx.sensitive_mode).await?,
        "branch" => run_shell_in(ctx.scope.base_dir(), "git branch -vv", 20, ctx.sensitive_mode).await?,
        "diff" => run_shell_in(ctx.scope.base_dir(), &format!("git diff{path_suffix}"), 30, ctx.sensitive_mode).await?,
        "staged_diff" => run_shell_in(ctx.scope.base_dir(), &format!("git diff --staged{path_suffix}"), 30, ctx.sensitive_mode).await?,
        "show" => {
            let rev = args.get("rev").and_then(|v| v.as_str()).unwrap_or("HEAD");
            run_shell_in(ctx.scope.base_dir(), &format!("git show --stat {rev}{path_suffix}"), 20, ctx.sensitive_mode).await?
        }
        "log" => {
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(20).min(100);
            run_shell_in(ctx.scope.base_dir(), &format!("git log --oneline -n {limit}"), 20, ctx.sensitive_mode).await?
        }
        other => return Err(anyhow!("unknown git_read op: {other}")),
    };
    Ok(cap_head_output(&out, max_lines, MAX_CMD_BYTES))
}

async fn dispatch_git_write(ctx: &ToolContext, args: &Value) -> Result<String> {
    ensure_writable(ctx)?;
    let op = req_str(args, "op")?;
    match op {
        "add" => {
            let ps = args.get("pathspec").and_then(|v| v.as_str()).unwrap_or(".");
            run_shell_in(ctx.scope.base_dir(), &format!("git add -- {ps}"), 20, ctx.sensitive_mode).await
        }
        "commit" => {
            let msg = req_str(args, "message")?.replace('"', "'");
            run_shell_in(ctx.scope.base_dir(), &format!("git commit -m \"{msg}\""), 30, ctx.sensitive_mode).await
        }
        "checkout" => {
            let branch = req_str(args, "branch")?;
            let create = args.get("create").and_then(|v| v.as_bool()).unwrap_or(false);
            let flag = if create { "-b " } else { "" };
            run_shell_in(ctx.scope.base_dir(), &format!("git checkout {flag}{branch}"), 20, ctx.sensitive_mode).await
        }
        "pull" => run_shell_in(ctx.scope.base_dir(), "git pull", 60, ctx.sensitive_mode).await,
        "push" => run_shell_in(ctx.scope.base_dir(), "git push", 60, ctx.sensitive_mode).await,
        other => Err(anyhow!("unknown git_write op: {other}")),
    }
}

async fn dispatch_docker(ctx: &ToolContext, args: &Value) -> Result<String> {
    match req_str(args, "op")? {
        "ps" => extra2::docker_ps(args).await,
        "logs" => extra2::docker_logs(ctx, args).await,
        "restart" => {
            ensure_writable(ctx)?;
            extra2::docker_restart(args).await
        }
        other => Err(anyhow!("unknown docker op: {other}")),
    }
}

async fn dispatch_net(args: &Value) -> Result<String> {
    match req_str(args, "op")? {
        "ping" => extra2::ping_host(args).await,
        "dns" => extra2::dns_lookup(args).await,
        "public_ip" => extra2::public_ip().await,
        other => Err(anyhow!("unknown net op: {other}")),
    }
}

async fn dispatch_db(ctx: &ToolContext, args: &Value) -> Result<String> {
    let query = req_str(args, "query")?;
    match req_str(args, "engine")? {
        "sqlite" => {
            let path = args.get("path").or_else(|| args.get("db_path")).and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing 'path' for sqlite"))?;
            extra2::sqlite_query(ctx, &json!({ "db_path": path, "sql": query })).await
        }
        "postgres" => {
            let dsn = req_str(args, "dsn")?;
            extra2::postgres_query(&json!({ "dsn": dsn, "sql": query })).await
        }
        "redis" => {
            let mut m = json!({ "command": query });
            if let Some(u) = args.get("url") {
                m["url"] = u.clone();
            }
            extra2::redis_cmd(&m).await
        }
        other => Err(anyhow!("unknown db_query engine: {other}")),
    }
}

async fn dispatch_desktop(ctx: &ToolContext, args: &Value) -> Result<String> {
    match req_str(args, "op")? {
        "screenshot" => extra::take_screenshot(ctx, args).await,
        "mouse" => {
            ensure_writable(ctx)?;
            extra::mouse_action(args).await
        }
        "type_text" => {
            ensure_writable(ctx)?;
            extra2::type_text(args).await
        }
        "hotkey" => {
            ensure_writable(ctx)?;
            extra2::send_hotkey(args).await
        }
        "get_clipboard" => extra::get_clipboard().await,
        "set_clipboard" => {
            ensure_writable(ctx)?;
            extra::set_clipboard(args).await
        }
        other => Err(anyhow!("unknown desktop op: {other}")),
    }
}

// ── Utilities ───────────────────────────────────────────────────────────────

pub(crate) fn cap_tail_output(text: &str, max_lines: usize, max_bytes: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let total = lines.len();
    let (tail_text, dropped_lines) = if total > max_lines {
        (lines[total - max_lines..].join("\n"), total - max_lines)
    } else {
        (text.to_string(), 0)
    };
    let (bounded, byte_trunc) = truncate_utf8(&tail_text, max_bytes);
    if dropped_lines > 0 || byte_trunc {
        format!("...[truncated {dropped_lines} lines]\n{bounded}")
    } else {
        bounded
    }
}

pub(crate) fn cap_head_output(text: &str, max_lines: usize, max_bytes: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let total = lines.len();
    let (head_text, dropped_lines) = if total > max_lines {
        (lines[..max_lines].join("\n"), total - max_lines)
    } else {
        (text.to_string(), 0)
    };
    let (bounded, byte_trunc) = truncate_utf8(&head_text, max_bytes);
    if dropped_lines > 0 || byte_trunc {
        format!("{bounded}\n...[truncated {dropped_lines} lines]")
    } else {
        bounded
    }
}

fn fmt_bytes(b: u64) -> String {
    if b < 1024 {
        format!("{b} B")
    } else if b < 1024 * 1024 {
        format!("{:.1} KB", b as f64 / 1024.0)
    } else {
        format!("{:.1} MB", b as f64 / (1024.0 * 1024.0))
    }
}

fn with_op(args: &Value, op: &str) -> Value {
    let mut v = args.clone();
    if let Some(obj) = v.as_object_mut() {
        obj.insert("op".to_string(), Value::String(op.to_string()));
    }
    v
}

fn undo_path(ctx: &ToolContext, abs: &Path) -> PathBuf {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut h = DefaultHasher::new();
    abs.to_string_lossy().hash(&mut h);
    ctx.data_dir.join("undo").join(format!("{:016x}.bak", h.finish()))
}

async fn save_undo(ctx: &ToolContext, abs: &Path) {
    if !abs.exists() {
        return;
    }
    let dest = undo_path(ctx, abs);
    if let Some(parent) = dest.parent() {
        let _ = tokio::fs::create_dir_all(parent).await;
    }
    let _ = tokio::fs::copy(abs, dest).await;
}

fn spec(name: &'static str, risk: ToolRisk, description: &str, input_schema: Value) -> ToolSpec {
    ToolSpec {
        name,
        risk,
        def: json!({ "name": name, "description": description, "inputSchema": input_schema }),
    }
}

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    args.get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing required string argument '{key}'"))
}

fn ensure_writable(ctx: &ToolContext) -> Result<()> {
    if ctx.read_only {
        return Err(anyhow!("this endpoint is configured read-only"));
    }
    Ok(())
}

fn check_sensitive(path: &str, mode: SensitiveMode) -> Result<()> {
    if mode == SensitiveMode::Strict && is_sensitive_path(path) {
        return Err(anyhow!(
            "sensitive path '{path}' blocked in strict mode (switch to idc mode to override)"
        ));
    }
    Ok(())
}

fn context_file_path(ctx: &ToolContext) -> PathBuf {
    let key = ctx.scope.slug().unwrap_or("global");
    ctx.data_dir.join("context").join(format!("{key}.md"))
}

async fn run_shell_in(cwd: &Path, command: &str, timeout_secs: u64, mode: SensitiveMode) -> Result<String> {
    let shell = if cfg!(windows) { "cmd" } else { "sh" };
    run_explicit_shell(cwd, shell, command, timeout_secs, mode).await
}

async fn run_explicit_shell(
    cwd: &Path,
    shell: &str,
    command: &str,
    timeout_secs: u64,
    mode: SensitiveMode,
) -> Result<String> {
    let mut cmd = match shell.to_lowercase().as_str() {
        "powershell" => {
            let mut c = Command::new("powershell");
            c.args(["-NoProfile", "-NonInteractive", "-Command", command]);
            c
        }
        "pwsh" => {
            let mut c = Command::new("pwsh");
            c.args(["-NoProfile", "-NonInteractive", "-Command", command]);
            c
        }
        "cmd" => {
            let mut c = Command::new("cmd");
            c.args(["/C", command]);
            c
        }
        "bash" => {
            let mut c = Command::new("bash");
            c.args(["-c", command]);
            c
        }
        "sh" => {
            let mut c = Command::new("sh");
            c.args(["-c", command]);
            c
        }
        other => return Err(anyhow!("unsupported shell: {other}")),
    };

    cmd.current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW

    let out = tokio::time::timeout(Duration::from_secs(timeout_secs), cmd.output())
        .await
        .map_err(|_| anyhow!("command timed out after {timeout_secs}s"))??;

    let mut combined = String::new();
    combined.push_str(&String::from_utf8_lossy(&out.stdout));
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !stderr.is_empty() {
        if !combined.is_empty() {
            combined.push('\n');
        }
        combined.push_str(&stderr);
    }
    let bounded = cap_tail_output(&combined, MAX_CMD_LINES, MAX_CMD_BYTES);
    let safe = if mode == SensitiveMode::Strict {
        redact_secrets(&bounded)
    } else {
        bounded
    };
    Ok(format!("exit={}\n{}", out.status.code().unwrap_or(-1), safe))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_ctx(profile: &str, read_only: bool) -> ToolContext {
        ToolContext {
            scope: AccessScope::Global {
                home: PathBuf::from("."),
                allow_all_partitions: false,
            },
            sensitive_mode: SensitiveMode::Strict,
            read_only,
            profile: profile.to_string(),
            allowed_tools: Vec::new(),
            blocked_tools: Vec::new(),
            data_dir: PathBuf::from("."),
        }
    }

    #[test]
    fn coding_profile_is_lean() {
        let tools = list_tools(&test_ctx("coding", false));
        assert_eq!(tools.len(), CODING_PROFILE.len());
    }

    #[test]
    fn read_only_hides_system_and_edit_tools() {
        let tools = list_tools(&test_ctx("full", true));
        for t in tools {
            let name = t["name"].as_str().unwrap();
            assert!(
                !matches!(
                    name,
                    "write_file"
                        | "run_command"
                        | "start_process"
                        | "docker"
                        | "desktop"
                        | "db_query"
                        | "git_write"
                        | "delete_directory"
                ),
                "read_only should hide {name}"
            );
        }
    }

    #[test]
    fn slice_lines_returns_header_and_range() {
        let sample = (1..=20).map(|i| format!("line {i}")).collect::<Vec<_>>().join("\n");
        let out = slice_lines(&sample, Some(5), Some(3), 1024);
        assert!(out.starts_with("[lines 5-7 of 20]"));
        assert!(out.contains("line 5\nline 6\nline 7"));
    }

    #[test]
    fn cap_tail_output_truncates_with_note() {
        let sample = (1..=300).map(|i| format!("L{i}")).collect::<Vec<_>>().join("\n");
        let out = cap_tail_output(&sample, 50, 16 * 1024);
        assert!(out.starts_with("...[truncated 250 lines]"));
        assert!(out.contains("L300"));
        assert!(!out.contains("L1\n"));
    }
}
