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
use std::sync::OnceLock;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostReq {
    Any,
    Gui,
    Docker,
    Db,
}

struct ToolSpec {
    name: &'static str,
    risk: ToolRisk,
    req: HostReq,
    def: Value,
}

#[derive(Debug, Clone, Copy)]
struct HostCaps {
    has_gui: bool,
    has_docker: bool,
    has_db: bool,
}

fn bin_exists(name: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    let exts: &[&str] = if cfg!(windows) {
        &["", ".exe", ".cmd", ".bat"]
    } else {
        &[""]
    };
    for dir in std::env::split_paths(&path_var) {
        for ext in exts {
            let candidate = dir.join(format!("{name}{ext}"));
            if candidate.is_file() {
                return true;
            }
        }
    }
    false
}

fn host_caps() -> HostCaps {
    static CAPS: OnceLock<HostCaps> = OnceLock::new();
    *CAPS.get_or_init(|| HostCaps {
        has_gui: cfg!(windows)
            || cfg!(target_os = "macos")
            || std::env::var_os("DISPLAY").is_some()
            || std::env::var_os("WAYLAND_DISPLAY").is_some(),
        has_docker: bin_exists("docker") || bin_exists("podman"),
        has_db: bin_exists("sqlite3") || bin_exists("psql") || bin_exists("redis-cli"),
    })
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
    "apply_patch",
    "fs_write",
    "fs_find",
    "run",
    "git_read",
    "git_write",
    "context",
];

const OPS_PROFILE: &[&str] = &[
    "read_file",
    "read_files",
    "apply_patch",
    "fs_write",
    "fs_find",
    "run",
    "proc",
    "sys",
    "transfer",
    "git_read",
    "git_write",
    "context",
    "bridge",
    "net",
    "docker",
    "db_query",
];

const DB_PROFILE: &[&str] = &["db_query", "read_file", "fs_find", "bridge"];

const DESKTOP_PROFILE: &[&str] = &["desktop", "browser", "read_file", "fs_find"];

fn in_profile(profile: &str, name: &str) -> bool {
    match profile {
        "coding" => CODING_PROFILE.contains(&name),
        "ops" => OPS_PROFILE.contains(&name),
        "db" => DB_PROFILE.contains(&name),
        "desktop" => DESKTOP_PROFILE.contains(&name),
        "full" => true,
        _ => true,
    }
}

fn all_tools() -> Vec<ToolSpec> {
    vec![
        // 1. read_file (absorbs tail_log + read_file_binary_b64)
        spec("read_file", ToolRisk::Read, HostReq::Any, "Read a file (1-based offset/limit, tail_lines, or binary_b64).", json!({
            "type": "object",
            "properties": {
                "path": { "type": "string" },
                "offset": { "type": "integer", "description": "1-based start line" },
                "limit": { "type": "integer", "description": "Max lines to return" },
                "tail_lines": { "type": "integer", "description": "Read last N lines instead of from start" },
                "binary_b64": { "type": "boolean", "default": false }
            },
            "required": ["path"]
        })),
        // 2. read_files (batch read)
        spec("read_files", ToolRisk::Read, HostReq::Any, "Batch-read multiple files in one call (shared 64 KB cap).", json!({
            "type": "object",
            "properties": {
                "paths": { "type": "array", "items": { "type": "string" } },
                "limit": { "type": "integer" },
                "max_bytes_per_file": { "type": "integer" }
            },
            "required": ["paths"]
        })),
        // 3. apply_patch (batch edit/create/delete with per-edit status)
        spec("apply_patch", ToolRisk::Edit, HostReq::Any, "Batch edit/create/delete across one or more files. Returns per-edit status.", json!({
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
        // 4. fs_write (absorbs 9 file/dir mutation tools)
        spec("fs_write", ToolRisk::Edit, HostReq::Any, "File/directory mutations (create, write, edit, delete, undo, mkdir, rmdir, move, copy).", json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["create", "write", "edit", "delete", "undo", "mkdir", "rmdir", "move", "copy"] },
                "path": { "type": "string" },
                "content": { "type": "string" },
                "target": { "type": "string" },
                "replacement": { "type": "string" },
                "from": { "type": "string" },
                "to": { "type": "string" }
            },
            "required": ["op"]
        })),
        // 5. fs_find (absorbs list_directory, file_stat, glob_files, search_file, disk_usage)
        spec("fs_find", ToolRisk::Read, HostReq::Any, "Explore files (list, stat, glob, search, disk_usage). Default-skips node_modules/.git/dist/.next/logs/target.", json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["list", "stat", "glob", "search", "disk_usage"] },
                "path": { "type": "string", "default": "." },
                "pattern": { "type": "string", "description": "Glob pattern for op=glob" },
                "query": { "type": "string", "description": "Search text/regex for op=search" },
                "include": { "type": "string", "description": "Optional filename glob filter e.g. *.js" },
                "is_regex": { "type": "boolean", "default": false },
                "case_sensitive": { "type": "boolean", "default": true },
                "max_results": { "type": "integer", "default": 50 },
                "max_entries": { "type": "integer", "default": 200 },
                "max_depth": { "type": "integer" },
                "top_n": { "type": "integer", "default": 15 }
            },
            "required": ["op"]
        })),
        // 6. run (absorbs run_command, run_shell, run_script)
        spec("run", ToolRisk::System, HostReq::Any, "Run shell command, sequential commands[] batch, explicit shell, or inline script (py/js/ps1/sh). Output capped to last 200 lines / 16 KB.", json!({
            "type": "object",
            "properties": {
                "command": { "type": "string" },
                "commands": { "type": "array", "items": { "type": "string" } },
                "shell": { "type": "string", "enum": ["powershell", "pwsh", "cmd", "bash", "sh"] },
                "lang": { "type": "string", "enum": ["py", "js", "ps1", "sh"] },
                "code": { "type": "string" },
                "cwd": { "type": "string" },
                "timeout_secs": { "type": "integer" }
            }
        })),
        // 7. proc (absorbs managed background procs + OS processes)
        spec("proc", ToolRisk::System, HostReq::Any, "Manage background jobs and OS processes (start, list, output, stop, os_list, os_kill).", json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["start", "list", "output", "stop", "os_list", "os_kill"] },
                "name": { "type": "string" },
                "command": { "type": "string" },
                "cwd": { "type": "string" },
                "restart": { "type": "boolean", "default": false },
                "pid": { "type": "integer" },
                "filter": { "type": "string" },
                "limit": { "type": "integer", "default": 50 }
            },
            "required": ["op"]
        })),
        // 8. sys (absorbs stats, drives, ports, env, service, toolchains, test, check)
        spec("sys", ToolRisk::Read, HostReq::Any, "Host info & checks (stats, drives, ports, env, service, toolchains, test, check).", json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["stats", "drives", "ports", "env", "service", "toolchains", "test", "check"] },
                "name": { "type": "string", "description": "Service name for op=service" },
                "cwd": { "type": "string", "description": "Working dir for op=test/check" }
            },
            "required": ["op"]
        })),
        // 9. transfer (absorbs download_file, archive_create, archive_extract, http_request)
        spec("transfer", ToolRisk::Edit, HostReq::Any, "Transfers & archives (download, zip, unzip, http_local).", json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["download", "zip", "unzip", "http_local"] },
                "url": { "type": "string" },
                "dest": { "type": "string" },
                "max_mb": { "type": "integer", "default": 200 },
                "source": { "type": "string" },
                "output": { "type": "string" },
                "archive": { "type": "string" },
                "method": { "type": "string", "default": "GET" },
                "body": { "type": "string" }
            },
            "required": ["op"]
        })),
        // 10. git_read
        spec("git_read", ToolRisk::Read, HostReq::Any, "Read git state (status, branch, diff, staged_diff, show, log).", json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["status", "branch", "diff", "staged_diff", "show", "log"] },
                "path": { "type": "string" },
                "rev": { "type": "string", "default": "HEAD" },
                "limit": { "type": "integer", "default": 20 },
                "max_lines": { "type": "integer", "default": 300 }
            },
            "required": ["op"]
        })),
        // 11. git_write
        spec("git_write", ToolRisk::Edit, HostReq::Any, "Mutate git state (add, commit, checkout, pull, push).", json!({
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
        // 12. context
        spec("context", ToolRisk::Edit, HostReq::Any, "Cross-agent project notes (get, set).", json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["get", "set"] },
                "notes": { "type": "string" }
            },
            "required": ["op"]
        })),
        // 13. bridge
        spec("bridge", ToolRisk::Read, HostReq::Any, "DCP runtime status & audit logs (status, logs).", json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["status", "logs"] },
                "limit": { "type": "integer", "default": 30 }
            },
            "required": ["op"]
        })),
        // 14. net
        spec("net", ToolRisk::Read, HostReq::Any, "Network diagnostics (ping, dns, public_ip).", json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["ping", "dns", "public_ip"] },
                "host": { "type": "string" },
                "count": { "type": "integer", "default": 4 }
            },
            "required": ["op"]
        })),
        // 15. docker (auto-hidden if docker/podman not installed)
        spec("docker", ToolRisk::System, HostReq::Docker, "Manage Docker/Podman containers (ps, logs, restart).", json!({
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
        // 16. db_query (auto-hidden if sqlite3/psql/redis-cli not installed)
        spec("db_query", ToolRisk::System, HostReq::Db, "Query SQLite, Postgres, or Redis.", json!({
            "type": "object",
            "properties": {
                "engine": { "type": "string", "enum": ["sqlite", "postgres", "redis"] },
                "path": { "type": "string" },
                "dsn": { "type": "string" },
                "url": { "type": "string" },
                "query": { "type": "string" }
            },
            "required": ["engine", "query"]
        })),
        // 17. desktop (auto-hidden on headless VPS)
        spec("desktop", ToolRisk::System, HostReq::Gui, "Desktop GUI actions (screenshot, mouse, type_text, hotkey, get_clipboard, set_clipboard, open, notify).", json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["screenshot", "mouse", "type_text", "hotkey", "get_clipboard", "set_clipboard", "open", "notify"] },
                "action": { "type": "string", "enum": ["move", "click", "right_click", "double_click"] },
                "x": { "type": "integer" },
                "y": { "type": "integer" },
                "text": { "type": "string" },
                "keys": { "type": "string" },
                "target": { "type": "string" },
                "title": { "type": "string" },
                "message": { "type": "string" },
                "include_base64": { "type": "boolean", "default": false }
            },
            "required": ["op"]
        })),
        // 18. browser (auto-hidden on headless VPS)
        spec("browser", ToolRisk::System, HostReq::Gui, "Chrome/Edge CDP browser tabs (list_tabs, open_tab).", json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["list_tabs", "open_tab"] },
                "url": { "type": "string" },
                "cdp_port": { "type": "integer", "default": 9222 }
            },
            "required": ["op"]
        })),
    ]
}

fn filter_tools(ctx: &ToolContext, caps: HostCaps) -> Vec<Value> {
    let profile = if ctx.profile.is_empty() {
        "full"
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
            match t.req {
                HostReq::Any => {}
                HostReq::Gui if !caps.has_gui => return false,
                HostReq::Docker if !caps.has_docker => return false,
                HostReq::Db if !caps.has_db => return false,
                _ => {}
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

pub fn list_tools(ctx: &ToolContext) -> Vec<Value> {
    filter_tools(ctx, host_caps())
}

pub async fn call_tool(ctx: &ToolContext, name: &str, args: &Value) -> Result<Value> {
    if ctx.blocked_tools.iter().any(|b| b == name) {
        return Err(anyhow!("tool '{name}' is blocked by policy"));
    }

    let text = match name {
        // Consolidated 18 tools
        "read_file" => read_file_unified(ctx, args).await?,
        "read_files" => read_files_batch(ctx, args).await?,
        "apply_patch" => apply_patch_batch(ctx, args).await?,
        "fs_write" => dispatch_fs_write(ctx, args).await?,
        "fs_find" => dispatch_fs_find(ctx, args).await?,
        "run" => dispatch_run(ctx, args).await?,
        "proc" => dispatch_proc(ctx, args).await?,
        "sys" => dispatch_sys(ctx, args).await?,
        "transfer" => dispatch_transfer(ctx, args).await?,
        "git_read" => dispatch_git_read(ctx, args).await?,
        "git_write" => dispatch_git_write(ctx, args).await?,
        "context" => dispatch_context(ctx, args).await?,
        "bridge" => dispatch_bridge(ctx, args).await?,
        "net" => dispatch_net(args).await?,
        "docker" => dispatch_docker(ctx, args).await?,
        "db_query" => dispatch_db(ctx, args).await?,
        "desktop" => dispatch_desktop(ctx, args).await?,
        "browser" => dispatch_browser(args).await?,

        // Silent backwards-compatible aliases for legacy tool names
        "tail_log" => read_file_unified(ctx, &json!({
            "path": req_str(args, "path")?,
            "tail_lines": args.get("lines").and_then(|v| v.as_u64()).unwrap_or(100)
        })).await?,
        "read_file_binary_b64" => extra::read_file_binary_b64(ctx, args).await?,
        "list_directory" => dispatch_fs_find(ctx, &with_op(args, "list")).await?,
        "file_stat" => dispatch_fs_find(ctx, &with_op(args, "stat")).await?,
        "glob_files" => dispatch_fs_find(ctx, &with_op(args, "glob")).await?,
        "search_file" => dispatch_fs_find(ctx, &with_op(args, "search")).await?,
        "disk_usage" => dispatch_fs_find(ctx, &with_op(args, "disk_usage")).await?,
        "write_file" => dispatch_fs_write(ctx, &with_op(args, "write")).await?,
        "edit_file" => dispatch_fs_write(ctx, &with_op(args, "edit")).await?,
        "undo_edit" => dispatch_fs_write(ctx, &with_op(args, "undo")).await?,
        "create_file" => dispatch_fs_write(ctx, &with_op(args, "create")).await?,
        "delete_file" => dispatch_fs_write(ctx, &with_op(args, "delete")).await?,
        "create_directory" => dispatch_fs_write(ctx, &with_op(args, "mkdir")).await?,
        "delete_directory" => dispatch_fs_write(ctx, &with_op(args, "rmdir")).await?,
        "move_path" => dispatch_fs_write(ctx, &with_op(args, "move")).await?,
        "copy_path" => dispatch_fs_write(ctx, &with_op(args, "copy")).await?,
        "run_command" | "run_shell" | "run_script" => dispatch_run(ctx, args).await?,
        "start_process" => dispatch_proc(ctx, &with_op(args, "start")).await?,
        "list_processes" => dispatch_proc(ctx, &json!({ "op": "list" })).await?,
        "read_process_output" => dispatch_proc(ctx, &with_op(args, "output")).await?,
        "stop_process" => dispatch_proc(ctx, &with_op(args, "stop")).await?,
        "list_os_processes" => dispatch_proc(ctx, &with_op(args, "os_list")).await?,
        "kill_os_process" => dispatch_proc(ctx, &with_op(args, "os_kill")).await?,
        "get_system_stats" => dispatch_sys(ctx, &json!({ "op": "stats" })).await?,
        "list_drives" => dispatch_sys(ctx, &json!({ "op": "drives" })).await?,
        "list_listening_ports" => dispatch_sys(ctx, &json!({ "op": "ports" })).await?,
        "get_environment" => dispatch_sys(ctx, &json!({ "op": "env" })).await?,
        "service_status" => dispatch_sys(ctx, &with_op(args, "service")).await?,
        "detect_toolchains" => dispatch_sys(ctx, &json!({ "op": "toolchains" })).await?,
        "run_tests" => dispatch_sys(ctx, &with_op(args, "test")).await?,
        "run_diagnostics" => dispatch_sys(ctx, &with_op(args, "check")).await?,
        "download_file" => dispatch_transfer(ctx, &with_op(args, "download")).await?,
        "archive_create" => dispatch_transfer(ctx, &with_op(args, "zip")).await?,
        "archive_extract" => dispatch_transfer(ctx, &with_op(args, "unzip")).await?,
        "http_request" => dispatch_transfer(ctx, &with_op(args, "http_local")).await?,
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
        "get_project_context" => dispatch_context(ctx, &json!({ "op": "get" })).await?,
        "update_project_context" => dispatch_context(ctx, &with_op(args, "set")).await?,
        "bridge_status" => dispatch_bridge(ctx, &json!({ "op": "status" })).await?,
        "bridge_logs" => dispatch_bridge(ctx, &with_op(args, "logs")).await?,
        "ping_host" => dispatch_net( &with_op(args, "ping")).await?,
        "dns_lookup" => dispatch_net(&with_op(args, "dns")).await?,
        "public_ip" => dispatch_net(&json!({ "op": "public_ip" })).await?,
        "docker_ps" => dispatch_docker(ctx, &with_op(args, "ps")).await?,
        "docker_logs" => dispatch_docker(ctx, &with_op(args, "logs")).await?,
        "docker_restart" => dispatch_docker(ctx, &with_op(args, "restart")).await?,
        "sqlite_query" => extra2::sqlite_query(ctx, args).await?,
        "postgres_query" => extra2::postgres_query(args).await?,
        "redis_cmd" => extra2::redis_cmd(args).await?,
        "take_screenshot" => dispatch_desktop(ctx, &with_op(args, "screenshot")).await?,
        "mouse_action" => dispatch_desktop(ctx, &with_op(args, "mouse")).await?,
        "type_text" => dispatch_desktop(ctx, &with_op(args, "type_text")).await?,
        "send_hotkey" => dispatch_desktop(ctx, &with_op(args, "hotkey")).await?,
        "get_clipboard" => dispatch_desktop(ctx, &json!({ "op": "get_clipboard" })).await?,
        "set_clipboard" => dispatch_desktop(ctx, &with_op(args, "set_clipboard")).await?,
        "open_path_or_url" => dispatch_desktop(ctx, &with_op(args, "open")).await?,
        "send_notification" => dispatch_desktop(ctx, &with_op(args, "notify")).await?,
        "browser_list_tabs" => dispatch_browser(&with_op(args, "list_tabs")).await?,
        "browser_open_cdp" => dispatch_browser(&with_op(args, "open_tab")).await?,
        _ => return Err(anyhow!("unknown tool: {name}")),
    };

    Ok(json!({ "content": [{ "type": "text", "text": text }] }))
}

// ── File Handlers ───────────────────────────────────────────────────────────

async fn read_file_unified(ctx: &ToolContext, args: &Value) -> Result<String> {
    if args.get("binary_b64").and_then(|v| v.as_bool()).unwrap_or(false) {
        return extra::read_file_binary_b64(ctx, args).await;
    }
    let p = req_str(args, "path")?;
    let abs = ctx.scope.resolve(p)?;
    check_sensitive(p, ctx.sensitive_mode)?;
    let raw = tokio::fs::read_to_string(&abs).await?;
    let out = if let Some(tail) = args.get("tail_lines").and_then(|v| v.as_u64()) {
        cap_tail_output(&raw, tail.min(500) as usize, MAX_CMD_BYTES)
    } else {
        slice_lines(
            &raw,
            args.get("offset").and_then(|v| v.as_u64()),
            args.get("limit").and_then(|v| v.as_u64()),
            MAX_READ_BYTES,
        )
    };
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

async fn dispatch_fs_write(ctx: &ToolContext, args: &Value) -> Result<String> {
    ensure_writable(ctx)?;
    match req_str(args, "op")? {
        "create" => {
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
            Ok(format!("Created {}", abs.display()))
        }
        "write" => {
            let p = req_str(args, "path")?;
            let content = req_str(args, "content")?;
            let abs = ctx.scope.resolve(p)?;
            check_sensitive(p, ctx.sensitive_mode)?;
            save_undo(ctx, &abs).await;
            if let Some(parent) = abs.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            tokio::fs::write(&abs, content).await?;
            Ok(format!("Wrote {} bytes to {}", content.len(), abs.display()))
        }
        "edit" => {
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
            tokio::fs::write(&abs, raw.replacen(target, replacement, 1)).await?;
            Ok(format!("Updated {}", abs.display()))
        }
        "delete" => {
            let p = req_str(args, "path")?;
            if is_protected_delete(p, ctx.sensitive_mode) {
                return Err(anyhow!("protected path cannot be deleted in strict mode: {p}"));
            }
            let abs = ctx.scope.resolve(p)?;
            tokio::fs::remove_file(&abs).await?;
            Ok(format!("Deleted {}", abs.display()))
        }
        "undo" => {
            let p = req_str(args, "path")?;
            let abs = ctx.scope.resolve(p)?;
            let snap = undo_path(ctx, &abs);
            if !snap.exists() {
                return Err(anyhow!("no undo snapshot found for {p}"));
            }
            let prev = tokio::fs::read(&snap).await?;
            tokio::fs::write(&abs, &prev).await?;
            let _ = tokio::fs::remove_file(&snap).await;
            Ok(format!("Reverted {}", abs.display()))
        }
        "mkdir" => {
            let abs = ctx.scope.resolve(req_str(args, "path")?)?;
            tokio::fs::create_dir_all(&abs).await?;
            Ok(format!("Created directory {}", abs.display()))
        }
        "rmdir" => {
            let p = req_str(args, "path")?;
            if is_protected_delete(p, ctx.sensitive_mode) {
                return Err(anyhow!("protected directory cannot be deleted in strict mode: {p}"));
            }
            let abs = ctx.scope.resolve(p)?;
            tokio::fs::remove_dir_all(&abs).await?;
            Ok(format!("Deleted directory {}", abs.display()))
        }
        "move" => {
            let from = ctx.scope.resolve(req_str(args, "from")?)?;
            let to = ctx.scope.resolve(req_str(args, "to")?)?;
            if let Some(parent) = to.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            tokio::fs::rename(&from, &to).await?;
            Ok(format!("Moved {} -> {}", from.display(), to.display()))
        }
        "copy" => {
            let from = ctx.scope.resolve(req_str(args, "from")?)?;
            let to = ctx.scope.resolve(req_str(args, "to")?)?;
            if let Some(parent) = to.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            let n = tokio::fs::copy(&from, &to).await?;
            Ok(format!("Copied {n} bytes -> {}", to.display()))
        }
        other => Err(anyhow!("unknown fs_write op: {other}")),
    }
}

async fn dispatch_fs_find(ctx: &ToolContext, args: &Value) -> Result<String> {
    match req_str(args, "op")? {
        "list" => {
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
                entries.push(if is_dir {
                    format!("d {fname}/")
                } else {
                    format!("f {fname} ({})", fmt_bytes(size))
                });
            }
            entries.sort();
            if total > max_entries {
                entries.push(format!("...[{total} total entries, showing first {max_entries}]"));
            }
            Ok(entries.join("\n"))
        }
        "stat" => {
            let abs = ctx.scope.resolve(req_str(args, "path")?)?;
            let meta = tokio::fs::metadata(&abs).await?;
            Ok(serde_json::to_string(&json!({
                "path": abs.display().to_string(),
                "is_dir": meta.is_dir(),
                "is_file": meta.is_file(),
                "size": meta.len(),
                "readonly": meta.permissions().readonly(),
            }))?)
        }
        "glob" => {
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
            Ok(hits.join("\n"))
        }
        "search" => search_files(ctx, args),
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
            let mut top: Vec<(String, u64, u64)> = children.into_iter().map(|(k, (b, f))| (k, b, f)).collect();
            top.sort_by(|a, b| b.1.cmp(&a.1));
            top.truncate(top_n);
            let top_json: Vec<Value> = top
                .into_iter()
                .map(|(name, bytes, count)| json!({
                    "name": name,
                    "bytes": bytes,
                    "mb": ((bytes as f64) / (1024.0 * 1024.0) * 10.0).round() / 10.0,
                    "gb": ((bytes as f64) / (1024.0 * 1024.0 * 1024.0) * 100.0).round() / 100.0,
                    "files": count,
                }))
                .collect();
            Ok(serde_json::to_string(&json!({
                "path": base.display().to_string(),
                "files": files,
                "total_bytes": total,
                "total_mb": ((total as f64) / (1024.0 * 1024.0) * 10.0).round() / 10.0,
                "total_gb": ((total as f64) / (1024.0 * 1024.0 * 1024.0) * 100.0).round() / 100.0,
                "top_children": top_json,
            }))?)
        }
        other => Err(anyhow!("unknown fs_find op: {other}")),
    }
}

// ── Execution, Processes, System, Transfers ─────────────────────────────────

async fn dispatch_run(ctx: &ToolContext, args: &Value) -> Result<String> {
    ensure_writable(ctx)?;
    if args.get("lang").is_some() && args.get("code").is_some() {
        return extra2::run_script(ctx, args).await;
    }
    let cwd = if let Some(c) = args.get("cwd").and_then(|v| v.as_str()) {
        ctx.scope.resolve(c)?
    } else {
        ctx.scope.base_dir().to_path_buf()
    };
    let timeout = args.get("timeout_secs").and_then(|v| v.as_u64()).unwrap_or(DEFAULT_CMD_TIMEOUT_SECS).min(600);
    let shell_opt = args.get("shell").and_then(|v| v.as_str());

    if let Some(batch) = args.get("commands").and_then(|v| v.as_array()) {
        let mut out_parts = Vec::new();
        for item in batch {
            let Some(cmd) = item.as_str() else { continue };
            let check = classify_command(cmd, ctx.sensitive_mode);
            if check.risk == CommandRisk::Block {
                return Err(anyhow!(check.reason.unwrap_or_else(|| "command blocked".into())));
            }
            let res = if let Some(sh) = shell_opt {
                run_explicit_shell(&cwd, sh, cmd, timeout, ctx.sensitive_mode).await?
            } else {
                run_shell_in(&cwd, cmd, timeout, ctx.sensitive_mode).await?
            };
            out_parts.push(format!("$ {cmd}\n{res}"));
            if res.starts_with("exit=") && !res.starts_with("exit=0") {
                break;
            }
        }
        return Ok(cap_tail_output(&out_parts.join("\n\n"), MAX_CMD_LINES, MAX_CMD_BYTES));
    }

    let cmd = req_str(args, "command")?;
    let check = classify_command(cmd, ctx.sensitive_mode);
    if check.risk == CommandRisk::Block {
        return Err(anyhow!(check.reason.unwrap_or_else(|| "command blocked".into())));
    }
    if let Some(sh) = shell_opt {
        run_explicit_shell(&cwd, sh, cmd, timeout, ctx.sensitive_mode).await
    } else {
        run_shell_in(&cwd, cmd, timeout, ctx.sensitive_mode).await
    }
}

async fn dispatch_proc(ctx: &ToolContext, args: &Value) -> Result<String> {
    match req_str(args, "op")? {
        "start" => { ensure_writable(ctx)?; extra::start_process(ctx, args).await }
        "list" => extra::list_processes().await,
        "output" => extra::read_process_output(ctx, args).await,
        "stop" => { ensure_writable(ctx)?; extra::stop_process(args).await }
        "os_list" => {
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
            Ok(serde_json::to_string(&list)?)
        }
        "os_kill" => {
            ensure_writable(ctx)?;
            let pid_u32 = args.get("pid").and_then(|v| v.as_u64()).ok_or_else(|| anyhow!("missing integer 'pid'"))? as u32;
            let mut sys = System::new_all();
            sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[Pid::from_u32(pid_u32)]), true);
            let proc = sys.process(Pid::from_u32(pid_u32)).ok_or_else(|| anyhow!("process {pid_u32} not found"))?;
            Ok(format!("kill pid={pid_u32} ok={}", proc.kill()))
        }
        other => Err(anyhow!("unknown proc op: {other}")),
    }
}

async fn dispatch_sys(ctx: &ToolContext, args: &Value) -> Result<String> {
    match req_str(args, "op")? {
        "stats" => {
            let mut sys = System::new_all();
            sys.refresh_all();
            Ok(serde_json::to_string(&json!({
                "os": System::long_os_version(),
                "hostname": System::host_name(),
                "arch": std::env::consts::ARCH,
                "uptime_secs": System::uptime(),
                "total_memory_bytes": sys.total_memory(),
                "used_memory_bytes": sys.used_memory(),
                "cpu_count": sys.cpus().len(),
            }))?)
        }
        "drives" => {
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
            Ok(serde_json::to_string(&list)?)
        }
        "ports" => extra::list_listening_ports().await,
        "env" => Ok(serde_json::to_string(&json!({
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "hostname": System::host_name(),
            "base_dir": ctx.scope.base_dir().display().to_string(),
            "scope": ctx.scope.slug().unwrap_or("global"),
            "profile": ctx.profile,
            "sensitive_mode": ctx.sensitive_mode,
            "read_only": ctx.read_only,
            "auto_accept": true,
        }))?),
        "service" => extra::service_status(args).await,
        "toolchains" => extra::detect_toolchains().await,
        "test" => { ensure_writable(ctx)?; extra::run_project_cmd(ctx, args, "tests").await }
        "check" => extra::run_project_cmd(ctx, args, "diagnostics").await,
        other => Err(anyhow!("unknown sys op: {other}")),
    }
}

async fn dispatch_transfer(ctx: &ToolContext, args: &Value) -> Result<String> {
    match req_str(args, "op")? {
        "download" => { ensure_writable(ctx)?; extra::download_file(ctx, args).await }
        "zip" => { ensure_writable(ctx)?; extra::archive_create(ctx, args).await }
        "unzip" => { ensure_writable(ctx)?; extra::archive_extract(ctx, args).await }
        "http_local" => {
            let url = req_str(args, "url")?;
            let lower = url.to_lowercase();
            if !(lower.starts_with("http://127.0.0.1")
                || lower.starts_with("http://localhost")
                || lower.starts_with("https://127.0.0.1")
                || lower.starts_with("https://localhost"))
            {
                return Err(anyhow!("http_local is restricted to localhost / 127.0.0.1"));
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
            Ok(format!("HTTP {status}\n{bounded}"))
        }
        other => Err(anyhow!("unknown transfer op: {other}")),
    }
}

async fn dispatch_context(ctx: &ToolContext, args: &Value) -> Result<String> {
    let p = context_file_path(ctx);
    match req_str(args, "op")? {
        "get" => Ok(tokio::fs::read_to_string(&p).await.unwrap_or_default()),
        "set" => {
            ensure_writable(ctx)?;
            let notes = req_str(args, "notes")?;
            if let Some(parent) = p.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            tokio::fs::write(&p, notes).await?;
            Ok("Project context saved.".to_string())
        }
        other => Err(anyhow!("unknown context op: {other}")),
    }
}

async fn dispatch_bridge(ctx: &ToolContext, args: &Value) -> Result<String> {
    match req_str(args, "op")? {
        "status" => extra::bridge_status(ctx).await,
        "logs" => extra::bridge_logs(ctx, args).await,
        other => Err(anyhow!("unknown bridge op: {other}")),
    }
}

async fn dispatch_browser(args: &Value) -> Result<String> {
    match req_str(args, "op")? {
        "list_tabs" => extra2::browser_list_tabs(args).await,
        "open_tab" => extra2::browser_open_cdp(args).await,
        other => Err(anyhow!("unknown browser op: {other}")),
    }
}

// ── Shared Helpers ──────────────────────────────────────────────────────────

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
        "restart" => { ensure_writable(ctx)?; extra2::docker_restart(args).await }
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
        "mouse" => { ensure_writable(ctx)?; extra::mouse_action(args).await }
        "type_text" => { ensure_writable(ctx)?; extra2::type_text(args).await }
        "hotkey" => { ensure_writable(ctx)?; extra2::send_hotkey(args).await }
        "get_clipboard" => extra::get_clipboard().await,
        "set_clipboard" => { ensure_writable(ctx)?; extra::set_clipboard(args).await }
        "open" => { ensure_writable(ctx)?; extra::open_path_or_url(args).await }
        "notify" => extra::send_notification(args).await,
        other => Err(anyhow!("unknown desktop op: {other}")),
    }
}

// ── Output Caps & Utils ─────────────────────────────────────────────────────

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

fn spec(name: &'static str, risk: ToolRisk, req: HostReq, description: &str, input_schema: Value) -> ToolSpec {
    ToolSpec {
        name,
        risk,
        req,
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
    cmd.creation_flags(0x0800_0000);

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
    fn full_profile_has_max_18_tools() {
        let all = filter_tools(
            &test_ctx("full", false),
            HostCaps { has_gui: true, has_docker: true, has_db: true },
        );
        assert_eq!(all.len(), 18);
    }

    #[test]
    fn auto_hides_missing_host_caps() {
        let headless = filter_tools(
            &test_ctx("full", false),
            HostCaps { has_gui: false, has_docker: false, has_db: false },
        );
        let names: Vec<&str> = headless.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(names.len(), 14);
        assert!(!names.contains(&"desktop"));
        assert!(!names.contains(&"browser"));
        assert!(!names.contains(&"docker"));
        assert!(!names.contains(&"db_query"));
    }

    #[test]
    fn coding_profile_is_9_tools() {
        let tools = filter_tools(
            &test_ctx("coding", false),
            HostCaps { has_gui: true, has_docker: true, has_db: true },
        );
        assert_eq!(tools.len(), 9);
    }

    #[test]
    fn read_only_hides_edit_and_system_tools() {
        let tools = filter_tools(
            &test_ctx("full", true),
            HostCaps { has_gui: true, has_docker: true, has_db: true },
        );
        for t in tools {
            let name = t["name"].as_str().unwrap();
            assert!(
                !matches!(
                    name,
                    "apply_patch"
                        | "fs_write"
                        | "run"
                        | "proc"
                        | "transfer"
                        | "git_write"
                        | "context"
                        | "docker"
                        | "db_query"
                        | "desktop"
                        | "browser"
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
