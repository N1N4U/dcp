use anyhow::{anyhow, Result};
use dcp_core::{redact_secrets, truncate_utf8, SensitiveMode};
use serde_json::{json, Value};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

use crate::extra::hide_console;
use crate::ToolContext;

// ── Keyboard & Hotkeys (Windows desktop) ────────────────────────────────────

pub async fn type_text(args: &Value) -> Result<String> {
    if !cfg!(windows) {
        return Err(anyhow!("type_text currently requires Windows desktop (use xdotool via run_shell on Linux)"));
    }
    let text = args
        .get("text")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing 'text'"))?;
    let escaped = text.replace('\'', "''");
    let script = format!(
        "Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.SendKeys]::SendWait('{escaped}')"
    );
    run_ps(&script).await?;
    Ok(format!("Typed {} char(s)", text.len()))
}

pub async fn send_hotkey(args: &Value) -> Result<String> {
    if !cfg!(windows) {
        return Err(anyhow!("send_hotkey currently requires Windows desktop (use xdotool via run_shell on Linux)"));
    }
    let keys = args
        .get("keys")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing 'keys' (SendKeys syntax, e.g. ^c, ^v, ^l, {{ENTER}}, %{{TAB}})"))?;
    let escaped = keys.replace('\'', "''");
    let script = format!(
        "Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.SendKeys]::SendWait('{escaped}')"
    );
    run_ps(&script).await?;
    Ok(format!("Sent hotkey {keys}"))
}

// ── Docker / Podman ─────────────────────────────────────────────────────────

pub async fn docker_ps(args: &Value) -> Result<String> {
    let all = args.get("all").and_then(|v| v.as_bool()).unwrap_or(false);
    let flag = if all { "-a" } else { "" };
    run_cli("sh_or_cmd", &format!("docker ps {flag} 2>&1 || podman ps {flag} 2>&1"), 20).await
}

pub async fn docker_logs(ctx: &ToolContext, args: &Value) -> Result<String> {
    let container = args
        .get("container")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing 'container'"))?;
    let tail = args.get("tail").and_then(|v| v.as_u64()).unwrap_or(100).min(1000);
    let max_lines = args.get("max_lines").and_then(|v| v.as_u64()).unwrap_or(200).min(1000) as usize;
    let raw = run_cli(
        "sh_or_cmd",
        &format!("docker logs --tail {tail} {container} 2>&1 || podman logs --tail {tail} {container} 2>&1"),
        20,
    )
    .await?;
    let bounded = crate::cap_tail_output(&raw, max_lines, 16 * 1024);
    Ok(if ctx.sensitive_mode == SensitiveMode::Strict {
        redact_secrets(&bounded)
    } else {
        bounded
    })
}

pub async fn docker_restart(args: &Value) -> Result<String> {
    let container = args
        .get("container")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing 'container'"))?;
    run_cli(
        "sh_or_cmd",
        &format!("docker restart {container} 2>&1 || podman restart {container} 2>&1"),
        30,
    )
    .await
}

// ── Network Diagnostics ─────────────────────────────────────────────────────

pub async fn ping_host(args: &Value) -> Result<String> {
    let host = args
        .get("host")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing 'host'"))?;
    let count = args.get("count").and_then(|v| v.as_u64()).unwrap_or(4).min(10);
    let cmd = if cfg!(windows) {
        format!("ping -n {count} {host}")
    } else {
        format!("ping -c {count} {host}")
    };
    run_cli("sh_or_cmd", &cmd, 20).await
}

pub async fn dns_lookup(args: &Value) -> Result<String> {
    let host = args
        .get("host")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing 'host'"))?;
    run_cli("sh_or_cmd", &format!("nslookup {host}"), 15).await
}

pub async fn public_ip() -> Result<String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;
    let ip = client.get("https://api.ipify.org").send().await?.text().await?;
    Ok(ip.trim().to_string())
}

// ── Inline Script Runner (.py / .js / .ps1 / .sh) ───────────────────────────

pub async fn run_script(ctx: &ToolContext, args: &Value) -> Result<String> {
    let lang = args
        .get("lang")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing 'lang' (py, js, ps1, sh)"))?;
    let code = args
        .get("code")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing 'code'"))?;
    let cwd = if let Some(c) = args.get("cwd").and_then(|v| v.as_str()) {
        ctx.scope.resolve(c)?
    } else {
        ctx.scope.base_dir().to_path_buf()
    };

    let (ext, runner) = match lang.to_lowercase().as_str() {
        "py" | "python" => ("py", if cfg!(windows) { "python" } else { "python3" }),
        "js" | "node" => ("js", "node"),
        "ps1" | "powershell" => ("ps1", "powershell"),
        "sh" | "bash" => ("sh", "sh"),
        other => return Err(anyhow!("unsupported script lang: {other} (use py, js, ps1, sh)")),
    };

    let tmp_dir = ctx.data_dir.join("tmp");
    tokio::fs::create_dir_all(&tmp_dir).await?;
    let tmp_file = tmp_dir.join(format!("dcp-script-{}.{ext}", chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)));
    tokio::fs::write(&tmp_file, code).await?;

    let mut cmd = Command::new(runner);
    if ext == "ps1" {
        cmd.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"]);
    }
    cmd.arg(&tmp_file)
        .current_dir(&cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    hide_console(&mut cmd);

    let out = tokio::time::timeout(Duration::from_secs(120), cmd.output()).await;
    let _ = tokio::fs::remove_file(&tmp_file).await;
    let out = out.map_err(|_| anyhow!("script timed out after 120s"))??;
    let mut combined = String::from_utf8_lossy(&out.stdout).to_string();
    let err = String::from_utf8_lossy(&out.stderr);
    if !err.is_empty() {
        combined.push('\n');
        combined.push_str(&err);
    }
    let (bounded, _) = truncate_utf8(&combined, 128 * 1024);
    Ok(format!(
        "exit={}\n{}",
        out.status.code().unwrap_or(-1),
        if ctx.sensitive_mode == SensitiveMode::Strict {
            redact_secrets(&bounded)
        } else {
            bounded
        }
    ))
}

// ── Database Query Helpers (read-only CLI wrappers) ─────────────────────────

pub async fn sqlite_query(ctx: &ToolContext, args: &Value) -> Result<String> {
    let db = ctx.scope.resolve(
        args.get("db_path")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing 'db_path'"))?,
    )?;
    let sql = args
        .get("sql")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing 'sql'"))?;
    let safe_sql = sql.replace('"', "'");
    let py = format!(
        "import sqlite3, json; c=sqlite3.connect(r'{}'); c.row_factory=sqlite3.Row; cur=c.execute(\"{}\"); print(json.dumps([dict(r) for r in cur.fetchall()[:200]], default=str))",
        db.display(),
        safe_sql
    );
    let mut cmd = Command::new(if cfg!(windows) { "python" } else { "python3" });
    cmd.args(["-c", &py]).stdout(Stdio::piped()).stderr(Stdio::piped());
    hide_console(&mut cmd);
    let out = cmd.output().await?;
    if !out.status.success() {
        return Err(anyhow!(String::from_utf8_lossy(&out.stderr).to_string()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

pub async fn postgres_query(args: &Value) -> Result<String> {
    let dsn = args
        .get("dsn")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing 'dsn'"))?;
    let sql = args
        .get("sql")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing 'sql'"))?;
    let mut cmd = Command::new("psql");
    cmd.args([dsn, "-c", sql, "--no-psqlrc"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    hide_console(&mut cmd);
    let out = cmd.output().await?;
    if !out.status.success() {
        return Err(anyhow!(String::from_utf8_lossy(&out.stderr).to_string()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

pub async fn redis_cmd(args: &Value) -> Result<String> {
    let url = args.get("url").and_then(|v| v.as_str()).unwrap_or("redis://127.0.0.1:6379");
    let command = args
        .get("command")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing 'command' (e.g. PING, INFO, GET key)"))?;
    let mut cmd = Command::new("redis-cli");
    cmd.args(["-u", url]);
    for part in command.split_whitespace() {
        cmd.arg(part);
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    hide_console(&mut cmd);
    let out = cmd.output().await?;
    if !out.status.success() {
        return Err(anyhow!(String::from_utf8_lossy(&out.stderr).to_string()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

// ── Browser CDP Helpers (Chrome/Edge --remote-debugging-port=9222) ─────────

pub async fn browser_list_tabs(args: &Value) -> Result<String> {
    let port = args.get("cdp_port").and_then(|v| v.as_u64()).unwrap_or(9222);
    let client = reqwest::Client::builder().timeout(Duration::from_secs(5)).build()?;
    let url = format!("http://127.0.0.1:{port}/json/list");
    let tabs: Value = client.get(&url).send().await?.json().await?;
    Ok(serde_json::to_string_pretty(&tabs)?)
}

pub async fn browser_open_cdp(args: &Value) -> Result<String> {
    let target_url = args
        .get("url")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing 'url'"))?;
    let port = args.get("cdp_port").and_then(|v| v.as_u64()).unwrap_or(9222);
    let client = reqwest::Client::builder().timeout(Duration::from_secs(5)).build()?;
    let endpoint = format!("http://127.0.0.1:{port}/json/new?{target_url}");
    let resp = client.put(&endpoint).send().await;
    match resp {
        Ok(r) if r.status().is_success() => {
            Ok(serde_json::to_string_pretty(&r.json::<Value>().await.unwrap_or(json!({"opened": target_url})))?)
        }
        _ => Err(anyhow!(
            "No CDP browser listening on 127.0.0.1:{port}. Launch Chrome/Edge with --remote-debugging-port={port}, or use open_path_or_url."
        )),
    }
}

// ── Internal helpers ────────────────────────────────────────────────────────

async fn run_ps(script: &str) -> Result<String> {
    let mut cmd = Command::new("powershell");
    cmd.args(["-NoProfile", "-Command", script])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    hide_console(&mut cmd);
    let out = cmd.output().await?;
    if !out.status.success() {
        return Err(anyhow!(String::from_utf8_lossy(&out.stderr).to_string()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

async fn run_cli(_mode: &str, command: &str, timeout_secs: u64) -> Result<String> {
    let mut cmd = if cfg!(windows) {
        let mut c = Command::new("cmd");
        c.args(["/C", command]);
        c
    } else {
        let mut c = Command::new("sh");
        c.args(["-c", command]);
        c
    };
    cmd.current_dir(Path::new("."))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    hide_console(&mut cmd);
    let out = tokio::time::timeout(Duration::from_secs(timeout_secs), cmd.output())
        .await
        .map_err(|_| anyhow!("command timed out after {timeout_secs}s"))??;
    let mut combined = String::from_utf8_lossy(&out.stdout).to_string();
    let err = String::from_utf8_lossy(&out.stderr);
    if !err.is_empty() && combined.is_empty() {
        combined.push_str(&err);
    }
    let (bounded, _) = truncate_utf8(&combined, 128 * 1024);
    Ok(bounded)
}
