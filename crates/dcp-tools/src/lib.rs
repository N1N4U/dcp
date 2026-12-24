mod extra;
mod extra2;

use anyhow::{anyhow, Result};
use dcp_core::{
    classify_command, is_protected_delete, is_sensitive_path, redact_secrets, truncate_utf8,
    AccessScope, CommandRisk, SensitiveMode,
};
use globset::Glob;
use ignore::WalkBuilder;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use sysinfo::{Disks, Pid, System};
use tokio::process::Command;

const MAX_READ_BYTES: usize = 256 * 1024;
const MAX_CMD_BYTES: usize = 128 * 1024;
const DEFAULT_CMD_TIMEOUT_SECS: u64 = 120;

#[derive(Debug, Clone)]
pub struct ToolContext {
    pub scope: AccessScope,
    pub sensitive_mode: SensitiveMode,
    pub read_only: bool,
    pub blocked_tools: Vec<String>,
    pub data_dir: PathBuf,
}

pub fn list_tools(ctx: &ToolContext) -> Vec<Value> {
    let all = vec![
        // Files & Directories
        tool_def("read_file", "Read a file (absolute or relative to route root).", json!({
            "type": "object", "properties": { "path": { "type": "string" } }, "required": ["path"]
        })),
        tool_def("list_directory", "List entries inside a directory.", json!({
            "type": "object", "properties": { "path": { "type": "string", "default": "." } }
        })),
        tool_def("file_stat", "Get file or directory metadata (size, type, readonly).", json!({
            "type": "object", "properties": { "path": { "type": "string" } }, "required": ["path"]
        })),
        tool_def("write_file", "Overwrite a file with new content (saves undo snapshot).", json!({
            "type": "object", "properties": { "path": { "type": "string" }, "content": { "type": "string" } }, "required": ["path", "content"]
        })),
        tool_def("edit_file", "Replace an exact text match inside a file (saves undo snapshot).", json!({
            "type": "object",
            "properties": { "path": { "type": "string" }, "target": { "type": "string" }, "replacement": { "type": "string" } },
            "required": ["path", "target", "replacement"]
        })),
        tool_def("apply_patch", "Apply search/replace edits across one or more files.", json!({
            "type": "object",
            "properties": {
                "edits": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "path": { "type": "string" },
                            "target": { "type": "string" },
                            "replacement": { "type": "string" }
                        },
                        "required": ["path", "target", "replacement"]
                    }
                }
            },
            "required": ["edits"]
        })),
        tool_def("undo_edit", "Revert the most recent DCP edit to a file.", json!({
            "type": "object", "properties": { "path": { "type": "string" } }, "required": ["path"]
        })),
        tool_def("create_file", "Create a new file (creates parent directories).", json!({
            "type": "object", "properties": { "path": { "type": "string" }, "content": { "type": "string" } }, "required": ["path", "content"]
        })),
        tool_def("delete_file", "Delete a file.", json!({
            "type": "object", "properties": { "path": { "type": "string" } }, "required": ["path"]
        })),
        tool_def("create_directory", "Create a directory recursively.", json!({
            "type": "object", "properties": { "path": { "type": "string" } }, "required": ["path"]
        })),
        tool_def("delete_directory", "Delete a directory recursively.", json!({
            "type": "object", "properties": { "path": { "type": "string" } }, "required": ["path"]
        })),
        tool_def("move_path", "Move or rename a file or directory.", json!({
            "type": "object", "properties": { "from": { "type": "string" }, "to": { "type": "string" } }, "required": ["from", "to"]
        })),
        tool_def("copy_path", "Copy a file.", json!({
            "type": "object", "properties": { "from": { "type": "string" }, "to": { "type": "string" } }, "required": ["from", "to"]
        })),
        tool_def("glob_files", "Find files matching a glob pattern.", json!({
            "type": "object", "properties": { "pattern": { "type": "string" }, "path": { "type": "string", "default": "." } }, "required": ["pattern"]
        })),
        tool_def("search_file", "Search text across files under a directory.", json!({
            "type": "object", "properties": { "query": { "type": "string" }, "path": { "type": "string", "default": "." } }, "required": ["query"]
        })),
        tool_def("tail_log", "Read the last N lines of a file efficiently.", json!({
            "type": "object", "properties": { "path": { "type": "string" }, "lines": { "type": "integer", "default": 100 } }, "required": ["path"]
        })),
        tool_def("disk_usage", "Fast native folder size summary with top-level breakdown (prefer this over PowerShell Get-ChildItem -Recurse).", json!({
            "type": "object",
            "properties": {
                "path": { "type": "string", "default": "." },
                "max_depth": { "type": "integer", "description": "Optional recursion depth cap" },
                "top_n": { "type": "integer", "default": 15, "description": "Return top N largest direct children" }
            }
        })),
        // Git
        tool_def("git_status", "Show git status summary.", json!({ "type": "object", "properties": {} })),
        tool_def("git_branch", "Show current git branch and upstream.", json!({ "type": "object", "properties": {} })),
        tool_def("git_diff", "Show unstaged git diff.", json!({ "type": "object", "properties": {} })),
        tool_def("git_staged_diff", "Show staged git diff.", json!({ "type": "object", "properties": {} })),
        tool_def("git_show", "Show a commit (default HEAD).", json!({
            "type": "object", "properties": { "rev": { "type": "string", "default": "HEAD" } }
        })),
        tool_def("git_log", "Show recent git commits.", json!({
            "type": "object", "properties": { "limit": { "type": "integer", "default": 20 } }
        })),
        tool_def("git_add", "Stage files for commit.", json!({
            "type": "object", "properties": { "pathspec": { "type": "string", "default": "." } }
        })),
        tool_def("git_commit", "Create a git commit.", json!({
            "type": "object", "properties": { "message": { "type": "string" } }, "required": ["message"]
        })),
        tool_def("git_checkout", "Switch or create a git branch.", json!({
            "type": "object", "properties": { "branch": { "type": "string" }, "create": { "type": "boolean", "default": false } }, "required": ["branch"]
        })),
        tool_def("git_pull", "Pull from git remote.", json!({ "type": "object", "properties": {} })),
        tool_def("git_push", "Push to git remote.", json!({ "type": "object", "properties": {} })),
        // Shells & Execution
        tool_def("run_command", "Execute a short command in the default OS shell. For long-running tasks (>30s), use start_process + read_process_output to avoid client timeouts.", json!({
            "type": "object",
            "properties": { "command": { "type": "string" }, "cwd": { "type": "string" }, "timeout_secs": { "type": "integer" } },
            "required": ["command"]
        })),
        tool_def("run_shell", "Execute a short command in an explicit shell (powershell, pwsh, cmd, bash, sh). For long-running tasks (>30s), use start_process + read_process_output to avoid client timeouts.", json!({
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
        tool_def("list_drives", "List drives/partitions/mount points with free/total space.", json!({ "type": "object", "properties": {} })),
        tool_def("get_system_stats", "CPU, RAM, hostname, OS, and uptime overview.", json!({ "type": "object", "properties": {} })),
        tool_def("list_os_processes", "List running OS processes (PID, name, memory MB).", json!({
            "type": "object", "properties": { "filter": { "type": "string" }, "limit": { "type": "integer", "default": 50 } }
        })),
        tool_def("kill_os_process", "Terminate an OS process by PID.", json!({
            "type": "object", "properties": { "pid": { "type": "integer" } }, "required": ["pid"]
        })),
        tool_def("http_request", "Make an HTTP request to localhost / 127.0.0.1 only.", json!({
            "type": "object",
            "properties": {
                "url": { "type": "string" },
                "method": { "type": "string", "default": "GET" },
                "body": { "type": "string" }
            },
            "required": ["url"]
        })),
        tool_def("get_environment", "Safe runtime/OS metadata (no secret env values).", json!({ "type": "object", "properties": {} })),
        tool_def("get_project_context", "Load persisted cross-agent project notes.", json!({ "type": "object", "properties": {} })),
        tool_def("update_project_context", "Update persisted cross-agent project notes.", json!({
            "type": "object", "properties": { "notes": { "type": "string" } }, "required": ["notes"]
        })),
        // Background Processes & Dev Servers
        tool_def("start_process", "Start a long-running background process (dev server, build, scan) and return immediately.", json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "command": { "type": "string" },
                "cwd": { "type": "string" },
                "restart": { "type": "boolean", "default": false }
            },
            "required": ["name", "command"]
        })),
        tool_def("list_processes", "List DCP-managed background processes.", json!({ "type": "object", "properties": {} })),
        tool_def("read_process_output", "Read stdout/stderr from a managed background process.", json!({
            "type": "object", "properties": { "name": { "type": "string" } }, "required": ["name"]
        })),
        tool_def("stop_process", "Stop a managed background process.", json!({
            "type": "object", "properties": { "name": { "type": "string" } }, "required": ["name"]
        })),
        tool_def("list_listening_ports", "List open listening TCP ports across the host.", json!({ "type": "object", "properties": {} })),
        // Testing, Diagnostics & Toolchains
        tool_def("detect_toolchains", "Detect installed runtimes and CLIs (node, npm, pnpm, bun, rust, go, python, git, docker, etc.).", json!({ "type": "object", "properties": {} })),
        tool_def("run_tests", "Auto-detect project type (Cargo/npm/pnpm/bun/go/pytest) and run tests.", json!({
            "type": "object", "properties": { "cwd": { "type": "string" } }
        })),
        tool_def("run_diagnostics", "Auto-detect project type and run checks (cargo check, tsc --noEmit, go vet, ruff).", json!({
            "type": "object", "properties": { "cwd": { "type": "string" } }
        })),
        // Binary, Transfers & Archives
        tool_def("read_file_binary_b64", "Read a small binary file as base64 (max 2 MiB).", json!({
            "type": "object", "properties": { "path": { "type": "string" } }, "required": ["path"]
        })),
        tool_def("download_file", "Stream a URL directly to disk (http/https only, default cap 200 MiB).", json!({
            "type": "object",
            "properties": {
                "url": { "type": "string" },
                "dest": { "type": "string" },
                "max_mb": { "type": "integer", "default": 200 }
            },
            "required": ["url", "dest"]
        })),
        tool_def("archive_create", "Create a .zip or .tar.gz archive from a file or folder.", json!({
            "type": "object", "properties": { "source": { "type": "string" }, "output": { "type": "string" } }, "required": ["source", "output"]
        })),
        tool_def("archive_extract", "Extract a .zip, .tar, or .tar.gz archive.", json!({
            "type": "object", "properties": { "archive": { "type": "string" }, "dest": { "type": "string", "default": "." } }, "required": ["archive"]
        })),
        // Desktop, Browser & OS Control
        tool_def("open_path_or_url", "Open a website URL, file, or app in the default browser / OS handler.", json!({
            "type": "object", "properties": { "target": { "type": "string" } }, "required": ["target"]
        })),
        tool_def("get_clipboard", "Read text from the OS clipboard.", json!({ "type": "object", "properties": {} })),
        tool_def("set_clipboard", "Write text to the OS clipboard.", json!({
            "type": "object", "properties": { "text": { "type": "string" } }, "required": ["text"]
        })),
        tool_def("send_notification", "Show a native OS desktop notification.", json!({
            "type": "object", "properties": { "title": { "type": "string", "default": "DCP" }, "message": { "type": "string" } }, "required": ["message"]
        })),
        tool_def("take_screenshot", "Capture the host screen to PNG (optional base64 return for UI inspection).", json!({
            "type": "object", "properties": { "include_base64": { "type": "boolean", "default": false } }
        })),
        tool_def("mouse_action", "Move or click the mouse cursor on Windows desktop (move, click, right_click, double_click).", json!({
            "type": "object",
            "properties": {
                "action": { "type": "string", "enum": ["move", "click", "right_click", "double_click"] },
                "x": { "type": "integer" },
                "y": { "type": "integer" }
            },
            "required": ["action", "x", "y"]
        })),
        tool_def("service_status", "Inspect a systemd, OpenRC, or Windows service status.", json!({
            "type": "object", "properties": { "name": { "type": "string" } }, "required": ["name"]
        })),
        // Self-Management
        tool_def("bridge_status", "Inspect DCP runtime metadata, route scope, and policy mode.", json!({ "type": "object", "properties": {} })),
        tool_def("bridge_logs", "Read recent DCP audit log entries.", json!({
            "type": "object", "properties": { "limit": { "type": "integer", "default": 30 } }
        })),
        // Keyboard & Hotkeys
        tool_def("type_text", "Type text via keyboard simulation (Windows desktop).", json!({
            "type": "object", "properties": { "text": { "type": "string" } }, "required": ["text"]
        })),
        tool_def("send_hotkey", "Send keyboard hotkey (SendKeys syntax e.g. ^c, ^v, {ENTER}, %{TAB}).", json!({
            "type": "object", "properties": { "keys": { "type": "string" } }, "required": ["keys"]
        })),
        // Docker / Podman
        tool_def("docker_ps", "List Docker or Podman containers.", json!({
            "type": "object", "properties": { "all": { "type": "boolean", "default": false } }
        })),
        tool_def("docker_logs", "Tail logs of a Docker/Podman container.", json!({
            "type": "object", "properties": { "container": { "type": "string" }, "tail": { "type": "integer", "default": 100 } }, "required": ["container"]
        })),
        tool_def("docker_restart", "Restart a Docker/Podman container.", json!({
            "type": "object", "properties": { "container": { "type": "string" } }, "required": ["container"]
        })),
        // Network Diagnostics
        tool_def("ping_host", "Ping a host or IP.", json!({
            "type": "object", "properties": { "host": { "type": "string" }, "count": { "type": "integer", "default": 4 } }, "required": ["host"]
        })),
        tool_def("dns_lookup", "Run DNS lookup via nslookup.", json!({
            "type": "object", "properties": { "host": { "type": "string" } }, "required": ["host"]
        })),
        tool_def("public_ip", "Get this machine's public outbound IP.", json!({ "type": "object", "properties": {} })),
        // Script Runner & Databases
        tool_def("run_script", "Run an inline script (py, js, ps1, sh) and return output.", json!({
            "type": "object",
            "properties": { "lang": { "type": "string", "enum": ["py", "js", "ps1", "sh"] }, "code": { "type": "string" }, "cwd": { "type": "string" } },
            "required": ["lang", "code"]
        })),
        tool_def("sqlite_query", "Query a local SQLite database file (returns JSON rows).", json!({
            "type": "object", "properties": { "db_path": { "type": "string" }, "sql": { "type": "string" } }, "required": ["db_path", "sql"]
        })),
        tool_def("postgres_query", "Query Postgres via psql CLI.", json!({
            "type": "object", "properties": { "dsn": { "type": "string" }, "sql": { "type": "string" } }, "required": ["dsn", "sql"]
        })),
        tool_def("redis_cmd", "Run a Redis command via redis-cli.", json!({
            "type": "object", "properties": { "url": { "type": "string" }, "command": { "type": "string" } }, "required": ["command"]
        })),
        // Browser CDP
        tool_def("browser_list_tabs", "List tabs from a Chrome/Edge CDP debug port (default 9222).", json!({
            "type": "object", "properties": { "cdp_port": { "type": "integer", "default": 9222 } }
        })),
        tool_def("browser_open_cdp", "Open a URL as a new tab in a Chrome/Edge CDP browser.", json!({
            "type": "object", "properties": { "url": { "type": "string" }, "cdp_port": { "type": "integer", "default": 9222 } }, "required": ["url"]
        })),
    ];

    all.into_iter()
        .filter(|t| {
            let name = t.get("name").and_then(|v| v.as_str()).unwrap_or("");
            if ctx.blocked_tools.iter().any(|b| b == name) {
                return false;
            }
            if ctx.read_only
                && matches!(
                    name,
                    "write_file"
                        | "edit_file"
                        | "apply_patch"
                        | "undo_edit"
                        | "create_file"
                        | "delete_file"
                        | "create_directory"
                        | "delete_directory"
                        | "move_path"
                        | "copy_path"
                        | "git_add"
                        | "git_commit"
                        | "git_checkout"
                        | "git_pull"
                        | "git_push"
                        | "run_command"
                        | "run_shell"
                        | "kill_os_process"
                        | "update_project_context"
                )
            {
                return false;
            }
            true
        })
        .collect()
}

pub async fn call_tool(ctx: &ToolContext, name: &str, args: &Value) -> Result<Value> {
    if ctx.blocked_tools.iter().any(|b| b == name) {
        return Err(anyhow!("tool '{name}' is blocked by policy"));
    }

    let text = match name {
        "read_file" => {
            let p = req_str(args, "path")?;
            let abs = ctx.scope.resolve(p)?;
            check_sensitive(p, ctx.sensitive_mode)?;
            let raw = tokio::fs::read_to_string(&abs).await?;
            let (out, _) = truncate_utf8(&raw, MAX_READ_BYTES);
            if ctx.sensitive_mode == SensitiveMode::Strict {
                redact_secrets(&out)
            } else {
                out
            }
        }
        "list_directory" => {
            let p = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
            let abs = ctx.scope.resolve(p)?;
            let mut entries = Vec::new();
            let mut rd = tokio::fs::read_dir(&abs).await?;
            while let Some(ent) = rd.next_entry().await? {
                let meta = ent.metadata().await.ok();
                entries.push(json!({
                    "name": ent.file_name().to_string_lossy(),
                    "is_dir": meta.as_ref().map(|m| m.is_dir()).unwrap_or(false),
                    "size": meta.as_ref().map(|m| m.len()).unwrap_or(0),
                }));
                if entries.len() >= 500 {
                    break;
                }
            }
            serde_json::to_string_pretty(&entries)?
        }
        "file_stat" => {
            let p = req_str(args, "path")?;
            let abs = ctx.scope.resolve(p)?;
            let meta = tokio::fs::metadata(&abs).await?;
            serde_json::to_string_pretty(&json!({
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
        "apply_patch" => {
            ensure_writable(ctx)?;
            let edits = args
                .get("edits")
                .and_then(|v| v.as_array())
                .ok_or_else(|| anyhow!("missing 'edits' array"))?;
            let mut applied = 0usize;
            for ed in edits {
                let p = req_str(ed, "path")?;
                let target = req_str(ed, "target")?;
                let replacement = req_str(ed, "replacement")?;
                let abs = ctx.scope.resolve(p)?;
                check_sensitive(p, ctx.sensitive_mode)?;
                let raw = tokio::fs::read_to_string(&abs).await?;
                if !raw.contains(target) {
                    return Err(anyhow!("target text not found in {p}"));
                }
                save_undo(ctx, &abs).await;
                let updated = raw.replacen(target, replacement, 1);
                tokio::fs::write(&abs, &updated).await?;
                applied += 1;
            }
            format!("Applied {applied} patch edit(s).")
        }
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
            let base = ctx.scope.resolve(base_arg)?;
            let matcher = Glob::new(pattern)?.compile_matcher();
            let mut hits = Vec::new();
            for entry in WalkBuilder::new(&base).max_depth(Some(8)).build().flatten() {
                if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                    continue;
                }
                let rel = entry.path().strip_prefix(&base).unwrap_or(entry.path());
                let rel_s = rel.to_string_lossy().replace('\\', "/");
                if ctx.sensitive_mode == SensitiveMode::Strict && is_sensitive_path(&rel_s) {
                    continue;
                }
                if matcher.is_match(rel) || matcher.is_match(&rel_s) {
                    hits.push(rel_s);
                    if hits.len() >= 300 {
                        break;
                    }
                }
            }
            serde_json::to_string_pretty(&hits)?
        }
        "search_file" => {
            let query = req_str(args, "query")?;
            let base_arg = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
            let base = ctx.scope.resolve(base_arg)?;
            let mut matches = Vec::new();
            for entry in WalkBuilder::new(&base).max_depth(Some(8)).build().flatten() {
                if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                    continue;
                }
                let rel = entry.path().strip_prefix(&base).unwrap_or(entry.path());
                let rel_s = rel.to_string_lossy().replace('\\', "/");
                if ctx.sensitive_mode == SensitiveMode::Strict && is_sensitive_path(&rel_s) {
                    continue;
                }
                let Ok(content) = std::fs::read_to_string(entry.path()) else {
                    continue;
                };
                for (i, line) in content.lines().enumerate() {
                    if line.contains(query) {
                        let snippet = if ctx.sensitive_mode == SensitiveMode::Strict {
                            redact_secrets(line)
                        } else {
                            line.to_string()
                        };
                        matches.push(format!("{rel_s}:{}: {}", i + 1, snippet));
                        if matches.len() >= 200 {
                            break;
                        }
                    }
                }
                if matches.len() >= 200 {
                    break;
                }
            }
            matches.join("\n")
        }
        "tail_log" => {
            let p = req_str(args, "path")?;
            let n = args.get("lines").and_then(|v| v.as_u64()).unwrap_or(100) as usize;
            let abs = ctx.scope.resolve(p)?;
            check_sensitive(p, ctx.sensitive_mode)?;
            let raw = tokio::fs::read_to_string(&abs).await?;
            let lines: Vec<&str> = raw.lines().collect();
            let start = lines.len().saturating_sub(n.min(2000));
            let joined = lines[start..].join("\n");
            if ctx.sensitive_mode == SensitiveMode::Strict {
                redact_secrets(&joined)
            } else {
                joined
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
        // Git
        "git_status" => run_shell_in(ctx.scope.base_dir(), "git status -sb", 20, ctx.sensitive_mode).await?,
        "git_branch" => run_shell_in(ctx.scope.base_dir(), "git branch -vv", 20, ctx.sensitive_mode).await?,
        "git_diff" => run_shell_in(ctx.scope.base_dir(), "git diff", 30, ctx.sensitive_mode).await?,
        "git_staged_diff" => run_shell_in(ctx.scope.base_dir(), "git diff --staged", 30, ctx.sensitive_mode).await?,
        "git_show" => {
            let rev = args.get("rev").and_then(|v| v.as_str()).unwrap_or("HEAD");
            run_shell_in(ctx.scope.base_dir(), &format!("git show --stat {rev}"), 20, ctx.sensitive_mode).await?
        }
        "git_log" => {
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(20).min(100);
            run_shell_in(ctx.scope.base_dir(), &format!("git log --oneline -n {limit}"), 20, ctx.sensitive_mode).await?
        }
        "git_add" => {
            ensure_writable(ctx)?;
            let ps = args.get("pathspec").and_then(|v| v.as_str()).unwrap_or(".");
            run_shell_in(ctx.scope.base_dir(), &format!("git add -- {ps}"), 20, ctx.sensitive_mode).await?
        }
        "git_commit" => {
            ensure_writable(ctx)?;
            let msg = req_str(args, "message")?.replace('"', "'");
            run_shell_in(ctx.scope.base_dir(), &format!("git commit -m \"{msg}\""), 30, ctx.sensitive_mode).await?
        }
        "git_checkout" => {
            ensure_writable(ctx)?;
            let branch = req_str(args, "branch")?;
            let create = args.get("create").and_then(|v| v.as_bool()).unwrap_or(false);
            let flag = if create { "-b " } else { "" };
            run_shell_in(ctx.scope.base_dir(), &format!("git checkout {flag}{branch}"), 20, ctx.sensitive_mode).await?
        }
        "git_pull" => {
            ensure_writable(ctx)?;
            run_shell_in(ctx.scope.base_dir(), "git pull", 60, ctx.sensitive_mode).await?
        }
        "git_push" => {
            ensure_writable(ctx)?;
            run_shell_in(ctx.scope.base_dir(), "git push", 60, ctx.sensitive_mode).await?
        }
        // Execution & Explicit Shells
        "run_command" => {
            ensure_writable(ctx)?;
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
            run_shell_in(&cwd, cmd, timeout, ctx.sensitive_mode).await?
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
            serde_json::to_string_pretty(&list)?
        }
        "get_system_stats" => {
            let mut sys = System::new_all();
            sys.refresh_all();
            serde_json::to_string_pretty(&json!({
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
            serde_json::to_string_pretty(&list)?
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
        "get_environment" => serde_json::to_string_pretty(&json!({
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "hostname": System::host_name(),
            "base_dir": ctx.scope.base_dir().display().to_string(),
            "scope": ctx.scope.slug().unwrap_or("global"),
            "sensitive_mode": ctx.sensitive_mode,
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
        // Desktop, Browser & OS Control
        "open_path_or_url" => { ensure_writable(ctx)?; extra::open_path_or_url(args).await? }
        "get_clipboard" => extra::get_clipboard().await?,
        "set_clipboard" => { ensure_writable(ctx)?; extra::set_clipboard(args).await? }
        "send_notification" => extra::send_notification(args).await?,
        "take_screenshot" => extra::take_screenshot(ctx, args).await?,
        "mouse_action" => { ensure_writable(ctx)?; extra::mouse_action(args).await? }
        "service_status" => extra::service_status(args).await?,
        // Self-Management
        "bridge_status" => extra::bridge_status(ctx).await?,
        "bridge_logs" => extra::bridge_logs(ctx, args).await?,
        // Keyboard & Hotkeys
        "type_text" => { ensure_writable(ctx)?; extra2::type_text(args).await? }
        "send_hotkey" => { ensure_writable(ctx)?; extra2::send_hotkey(args).await? }
        // Docker / Podman
        "docker_ps" => extra2::docker_ps(args).await?,
        "docker_logs" => extra2::docker_logs(ctx, args).await?,
        "docker_restart" => { ensure_writable(ctx)?; extra2::docker_restart(args).await? }
        // Network Diagnostics
        "ping_host" => extra2::ping_host(args).await?,
        "dns_lookup" => extra2::dns_lookup(args).await?,
        "public_ip" => extra2::public_ip().await?,
        // Script Runner & Databases
        "run_script" => { ensure_writable(ctx)?; extra2::run_script(ctx, args).await? }
        "sqlite_query" => extra2::sqlite_query(ctx, args).await?,
        "postgres_query" => extra2::postgres_query(args).await?,
        "redis_cmd" => extra2::redis_cmd(args).await?,
        // Browser CDP
        "browser_list_tabs" => extra2::browser_list_tabs(args).await?,
        "browser_open_cdp" => extra2::browser_open_cdp(args).await?,
        _ => return Err(anyhow!("unknown tool: {name}")),
    };

    Ok(json!({ "content": [{ "type": "text", "text": text }] }))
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

fn tool_def(name: &str, description: &str, input_schema: Value) -> Value {
    json!({ "name": name, "description": description, "inputSchema": input_schema })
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
    let (bounded, _) = truncate_utf8(&combined, MAX_CMD_BYTES);
    let safe = if mode == SensitiveMode::Strict {
        redact_secrets(&bounded)
    } else {
        bounded
    };
    Ok(format!("exit={}\n{}", out.status.code().unwrap_or(-1), safe))
}
