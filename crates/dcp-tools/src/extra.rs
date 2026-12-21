use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use dcp_core::{redact_secrets, truncate_utf8, AuditLog, SensitiveMode};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use sysinfo::System;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

use crate::ToolContext;

const MAX_PROC_LOG: usize = 256 * 1024;
const MAX_BIN_READ: usize = 2 * 1024 * 1024;

struct ManagedProc {
    command: String,
    pid: Option<u32>,
    output: Arc<Mutex<String>>,
    child: Child,
}

fn registry() -> &'static Mutex<HashMap<String, ManagedProc>> {
    static REG: OnceLock<Mutex<HashMap<String, ManagedProc>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn hide_console(cmd: &mut Command) {
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    let _ = cmd;
}

pub async fn start_process(ctx: &ToolContext, args: &Value) -> Result<String> {
    let name = args
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing 'name'"))?
        .to_string();
    let command = args
        .get("command")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing 'command'"))?
        .to_string();
    let cwd = if let Some(c) = args.get("cwd").and_then(|v| v.as_str()) {
        ctx.scope.resolve(c)?
    } else {
        ctx.scope.base_dir().to_path_buf()
    };

    let mut cmd = if cfg!(windows) {
        let mut c = Command::new("cmd");
        c.args(["/C", &command]);
        c
    } else {
        let mut c = Command::new("sh");
        c.args(["-c", &command]);
        c
    };
    cmd.current_dir(&cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    hide_console(&mut cmd);

    let mut child = cmd.spawn()?;
    let pid = child.id();
    let output = Arc::new(Mutex::new(String::new()));

    if let Some(stdout) = child.stdout.take() {
        let out_c = Arc::clone(&output);
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let mut buf = out_c.lock().await;
                buf.push_str(&line);
                buf.push('\n');
                if buf.len() > MAX_PROC_LOG {
                    let drain = buf.len() - MAX_PROC_LOG;
                    buf.drain(..drain);
                }
            }
        });
    }
    if let Some(stderr) = child.stderr.take() {
        let out_c = Arc::clone(&output);
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let mut buf = out_c.lock().await;
                buf.push_str("[err] ");
                buf.push_str(&line);
                buf.push('\n');
                if buf.len() > MAX_PROC_LOG {
                    let drain = buf.len() - MAX_PROC_LOG;
                    buf.drain(..drain);
                }
            }
        });
    }

    let mut map = registry().lock().await;
    if let Some(mut old) = map.remove(&name) {
        let _ = old.child.kill().await;
    }
    map.insert(
        name.clone(),
        ManagedProc {
            command,
            pid,
            output,
            child,
        },
    );
    Ok(format!("Started process '{name}' (pid={pid:?})"))
}

pub async fn list_processes() -> Result<String> {
    let mut map = registry().lock().await;
    let mut list = Vec::new();
    for (name, p) in map.iter_mut() {
        let running = p.child.try_wait().ok().flatten().is_none();
        list.push(json!({
            "name": name,
            "pid": p.pid,
            "command": p.command,
            "running": running,
        }));
    }
    Ok(serde_json::to_string_pretty(&list)?)
}

pub async fn read_process_output(ctx: &ToolContext, args: &Value) -> Result<String> {
    let name = args
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing 'name'"))?;
    let output_arc = {
        let map = registry().lock().await;
        map.get(name)
            .map(|p| Arc::clone(&p.output))
            .ok_or_else(|| anyhow!("process '{name}' not found"))?
    };
    let text = output_arc.lock().await.clone();
    let (bounded, _) = truncate_utf8(&text, 64 * 1024);
    Ok(if ctx.sensitive_mode == SensitiveMode::Strict {
        redact_secrets(&bounded)
    } else {
        bounded
    })
}

pub async fn stop_process(args: &Value) -> Result<String> {
    let name = args
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing 'name'"))?;
    let mut map = registry().lock().await;
    let Some(mut p) = map.remove(name) else {
        return Err(anyhow!("process '{name}' not found"));
    };
    let _ = p.child.kill().await;
    Ok(format!("Stopped process '{name}'"))
}

pub async fn list_listening_ports() -> Result<String> {
    let mut cmd = if cfg!(windows) {
        let mut c = Command::new("netstat");
        c.args(["-ano", "-p", "TCP"]);
        c
    } else {
        let mut c = Command::new("sh");
        c.args(["-c", "ss -tulnp 2>/dev/null || netstat -tulnp 2>/dev/null"]);
        c
    };
    hide_console(&mut cmd);
    let out = cmd.output().await?;
    let text = String::from_utf8_lossy(&out.stdout);
    let filtered: Vec<&str> = if cfg!(windows) {
        text.lines().filter(|l| l.contains("LISTENING")).take(120).collect()
    } else {
        text.lines().take(120).collect()
    };
    Ok(filtered.join("\n"))
}

pub async fn detect_toolchains() -> Result<String> {
    let bins = [
        ("node", "--version"),
        ("npm", "--version"),
        ("pnpm", "--version"),
        ("bun", "--version"),
        ("rustc", "--version"),
        ("cargo", "--version"),
        ("go", "version"),
        ("python", "--version"),
        ("python3", "--version"),
        ("pip", "--version"),
        ("git", "--version"),
        ("docker", "--version"),
        ("ffmpeg", "-version"),
        ("cloudflared", "--version"),
        ("ngrok", "version"),
        ("tar", "--version"),
    ];
    let mut found = serde_json::Map::new();
    for (bin, arg) in bins {
        let mut cmd = Command::new(bin);
        cmd.arg(arg).stdout(Stdio::piped()).stderr(Stdio::piped());
        hide_console(&mut cmd);
        let status = tokio::time::timeout(Duration::from_secs(3), cmd.output()).await;
        match status {
            Ok(Ok(out)) if out.status.success() => {
                let raw = String::from_utf8_lossy(&out.stdout);
                let line = raw
                    .lines()
                    .next()
                    .or_else(|| {
                        let e = String::from_utf8_lossy(&out.stderr);
                        e.lines().next().map(|_| "installed")
                    })
                    .unwrap_or("installed")
                    .trim()
                    .to_string();
                found.insert(bin.to_string(), json!(line));
            }
            _ => {}
        }
    }
    Ok(serde_json::to_string_pretty(&Value::Object(found))?)
}

pub async fn run_project_cmd(ctx: &ToolContext, args: &Value, kind: &str) -> Result<String> {
    let cwd = if let Some(c) = args.get("cwd").and_then(|v| v.as_str()) {
        ctx.scope.resolve(c)?
    } else {
        ctx.scope.base_dir().to_path_buf()
    };
    let command = detect_project_command(&cwd, kind)?;
    run_simple(&cwd, &command, 180, ctx.sensitive_mode).await
}

fn detect_project_command(cwd: &Path, kind: &str) -> Result<String> {
    if cwd.join("Cargo.toml").exists() {
        return Ok(if kind == "tests" {
            "cargo test".into()
        } else {
            "cargo check".into()
        });
    }
    if cwd.join("package.json").exists() {
        let runner = if cwd.join("pnpm-lock.yaml").exists() {
            "pnpm"
        } else if cwd.join("bun.lockb").exists() || cwd.join("bun.lock").exists() {
            "bun"
        } else {
            "npm"
        };
        return Ok(if kind == "tests" {
            format!("{runner} test")
        } else if runner == "npm" {
            "npx tsc --noEmit".into()
        } else {
            format!("{runner} exec tsc --noEmit")
        });
    }
    if cwd.join("go.mod").exists() {
        return Ok(if kind == "tests" {
            "go test ./...".into()
        } else {
            "go vet ./...".into()
        });
    }
    if cwd.join("pyproject.toml").exists() || cwd.join("requirements.txt").exists() {
        return Ok(if kind == "tests" {
            "pytest".into()
        } else {
            "ruff check .".into()
        });
    }
    Err(anyhow!(
        "could not auto-detect project type in {} (no Cargo.toml, package.json, go.mod, or pyproject.toml)",
        cwd.display()
    ))
}

pub async fn read_file_binary_b64(ctx: &ToolContext, args: &Value) -> Result<String> {
    let p = args
        .get("path")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing 'path'"))?;
    let abs = ctx.scope.resolve(p)?;
    let bytes = tokio::fs::read(&abs).await?;
    if bytes.len() > MAX_BIN_READ {
        return Err(anyhow!(
            "file exceeds max binary read limit ({} bytes > {MAX_BIN_READ})",
            bytes.len()
        ));
    }
    Ok(STANDARD.encode(&bytes))
}

pub async fn download_file(ctx: &ToolContext, args: &Value) -> Result<String> {
    let url = args
        .get("url")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing 'url'"))?;
    let dest = ctx.scope.resolve(
        args.get("dest")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing 'dest'"))?,
    )?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .build()?;
    let bytes = client.get(url).send().await?.bytes().await?;
    if let Some(parent) = dest.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    tokio::fs::write(&dest, &bytes).await?;
    Ok(format!("Downloaded {} bytes -> {}", bytes.len(), dest.display()))
}

pub async fn archive_create(ctx: &ToolContext, args: &Value) -> Result<String> {
    let source = ctx.scope.resolve(
        args.get("source")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing 'source'"))?,
    )?;
    let out_path = ctx.scope.resolve(
        args.get("output")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing 'output'"))?,
    )?;
    let mut cmd = Command::new("tar");
    let flag = if out_path.to_string_lossy().ends_with(".zip") {
        "-a"
    } else {
        "-z"
    };
    cmd.args([
        flag,
        "-cf",
        &out_path.to_string_lossy(),
        "-C",
        &source.parent().unwrap_or(Path::new(".")).to_string_lossy(),
        &source
            .file_name()
            .unwrap_or_default()
            .to_string_lossy(),
    ]);
    hide_console(&mut cmd);
    let out = cmd.output().await?;
    if !out.status.success() {
        return Err(anyhow!(
            "tar failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(format!("Created archive {}", out_path.display()))
}

pub async fn archive_extract(ctx: &ToolContext, args: &Value) -> Result<String> {
    let archive = ctx.scope.resolve(
        args.get("archive")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing 'archive'"))?,
    )?;
    let dest = ctx.scope.resolve(
        args.get("dest")
            .and_then(|v| v.as_str())
            .unwrap_or("."),
    )?;
    tokio::fs::create_dir_all(&dest).await?;
    let mut cmd = Command::new("tar");
    cmd.args([
        "-xf",
        &archive.to_string_lossy(),
        "-C",
        &dest.to_string_lossy(),
    ]);
    hide_console(&mut cmd);
    let out = cmd.output().await?;
    if !out.status.success() {
        return Err(anyhow!(
            "tar extract failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(format!("Extracted {} -> {}", archive.display(), dest.display()))
}

pub async fn open_path_or_url(args: &Value) -> Result<String> {
    let target = args
        .get("target")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing 'target'"))?;
    let mut cmd = if cfg!(windows) {
        let mut c = Command::new("cmd");
        c.args(["/C", "start", "", target]);
        c
    } else if cfg!(target_os = "macos") {
        let mut c = Command::new("open");
        c.arg(target);
        c
    } else {
        let mut c = Command::new("xdg-open");
        c.arg(target);
        c
    };
    hide_console(&mut cmd);
    cmd.spawn()?;
    Ok(format!("Opened {target}"))
}

pub async fn get_clipboard() -> Result<String> {
    let mut cmd = if cfg!(windows) {
        let mut c = Command::new("powershell");
        c.args(["-NoProfile", "-Command", "Get-Clipboard"]);
        c
    } else if cfg!(target_os = "macos") {
        Command::new("pbpaste")
    } else {
        let mut c = Command::new("sh");
        c.args(["-c", "wl-paste 2>/dev/null || xclip -o -selection clipboard"]);
        c
    };
    hide_console(&mut cmd);
    let out = cmd.output().await?;
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

pub async fn set_clipboard(args: &Value) -> Result<String> {
    let text = args
        .get("text")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing 'text'"))?;
    let safe = text.replace('\'', "''");
    let mut cmd = if cfg!(windows) {
        let mut c = Command::new("powershell");
        c.args(["-NoProfile", "-Command", &format!("Set-Clipboard -Value '{safe}'")]);
        c
    } else if cfg!(target_os = "macos") {
        let mut c = Command::new("sh");
        c.args(["-c", &format!("printf '%s' '{}' | pbcopy", text.replace('\'', "'\\''"))]);
        c
    } else {
        let mut c = Command::new("sh");
        c.args([
            "-c",
            &format!(
                "printf '%s' '{}' | (wl-copy 2>/dev/null || xclip -selection clipboard)",
                text.replace('\'', "'\\''")
            ),
        ]);
        c
    };
    hide_console(&mut cmd);
    let out = cmd.output().await?;
    if !out.status.success() {
        return Err(anyhow!("clipboard command failed"));
    }
    Ok("Clipboard updated.".into())
}

pub async fn send_notification(args: &Value) -> Result<String> {
    let title = args.get("title").and_then(|v| v.as_str()).unwrap_or("DCP");
    let message = args
        .get("message")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing 'message'"))?;
    let mut cmd = if cfg!(windows) {
        let script = format!(
            "Add-Type -AssemblyName System.Windows.Forms; $n = New-Object System.Windows.Forms.NotifyIcon; $n.Icon = [System.Drawing.SystemIcons]::Information; $n.Visible = $true; $n.ShowBalloonTip(4000, '{}', '{}', 'Info'); Start-Sleep -Seconds 1; $n.Dispose()",
            title.replace('\'', "''"),
            message.replace('\'', "''")
        );
        let mut c = Command::new("powershell");
        c.args(["-NoProfile", "-Command", &script]);
        c
    } else if cfg!(target_os = "macos") {
        let mut c = Command::new("osascript");
        c.args([
            "-e",
            &format!(
                "display notification \"{}\" with title \"{}\"",
                message.replace('"', "'"),
                title.replace('"', "'")
            ),
        ]);
        c
    } else {
        let mut c = Command::new("notify-send");
        c.args([title, message]);
        c
    };
    hide_console(&mut cmd);
    let _ = cmd.spawn();
    Ok("Notification sent.".into())
}

pub async fn take_screenshot(ctx: &ToolContext, args: &Value) -> Result<String> {
    let include_b64 = args
        .get("include_base64")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let shot_dir = ctx.data_dir.join("screenshots");
    tokio::fs::create_dir_all(&shot_dir).await?;
    let filename = format!("shot-{}.png", chrono::Utc::now().format("%Y%m%d-%H%M%S"));
    let dest = shot_dir.join(&filename);
    let dest_s = dest.display().to_string();

    let mut cmd = if cfg!(windows) {
        let ps = format!(
            "Add-Type -AssemblyName System.Windows.Forms,System.Drawing; $b=[System.Windows.Forms.SystemInformation]::VirtualScreen; $bmp=New-Object System.Drawing.Bitmap $b.Width,$b.Height; $g=[System.Drawing.Graphics]::FromImage($bmp); $g.CopyFromScreen($b.Left,$b.Top,0,0,$bmp.Size); $bmp.Save('{}',[System.Drawing.Imaging.ImageFormat]::Png); $g.Dispose(); $bmp.Dispose()",
            dest_s.replace('\'', "''")
        );
        let mut c = Command::new("powershell");
        c.args(["-NoProfile", "-Command", &ps]);
        c
    } else if cfg!(target_os = "macos") {
        let mut c = Command::new("screencapture");
        c.args(["-x", &dest_s]);
        c
    } else {
        let mut c = Command::new("sh");
        c.args(["-c", &format!("grim '{dest_s}' 2>/dev/null || scrot '{dest_s}'")]);
        c
    };
    hide_console(&mut cmd);
    let out = cmd.output().await?;
    if !out.status.success() || !dest.exists() {
        return Err(anyhow!(
            "screenshot failed (requires desktop session): {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }

    if include_b64 {
        let bytes = tokio::fs::read(&dest).await?;
        let b64 = if bytes.len() <= MAX_BIN_READ {
            Some(STANDARD.encode(&bytes))
        } else {
            None
        };
        Ok(serde_json::to_string_pretty(&json!({
            "path": dest_s,
            "size_bytes": bytes.len(),
            "base64_png": b64,
        }))?)
    } else {
        Ok(format!("Saved screenshot: {dest_s}"))
    }
}

pub async fn mouse_action(args: &Value) -> Result<String> {
    if !cfg!(windows) {
        return Err(anyhow!(
            "mouse_action currently supports Windows desktop sessions (use xdotool via run_shell on Linux)"
        ));
    }
    let action = args
        .get("action")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing 'action' (move, click, right_click, double_click)"))?;
    let x = args.get("x").and_then(|v| v.as_i64()).unwrap_or(0);
    let y = args.get("y").and_then(|v| v.as_i64()).unwrap_or(0);

    let click_code = match action {
        "move" => "",
        "click" => "[M]::mouse_event(2,0,0,0,0);[M]::mouse_event(4,0,0,0,0);",
        "right_click" => "[M]::mouse_event(8,0,0,0,0);[M]::mouse_event(16,0,0,0,0);",
        "double_click" => "[M]::mouse_event(2,0,0,0,0);[M]::mouse_event(4,0,0,0,0);Start-Sleep -Milliseconds 60;[M]::mouse_event(2,0,0,0,0);[M]::mouse_event(4,0,0,0,0);",
        other => return Err(anyhow!("unsupported mouse action: {other}")),
    };

    let ps = format!(
        "Add-Type -MemberDefinition '[DllImport(\"user32.dll\")]public static extern bool SetCursorPos(int x,int y);[DllImport(\"user32.dll\")]public static extern void mouse_event(int f,int x,int y,int d,int e);' -Name M -Namespace Win32; [Win32.M]::SetCursorPos({x},{y})|Out-Null; {}",
        click_code.replace("[M]", "[Win32.M]")
    );
    let mut cmd = Command::new("powershell");
    cmd.args(["-NoProfile", "-Command", &ps]);
    hide_console(&mut cmd);
    let out = cmd.output().await?;
    if !out.status.success() {
        return Err(anyhow!(
            "mouse_action failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(format!("mouse {action} at ({x}, {y})"))
}

pub async fn service_status(args: &Value) -> Result<String> {
    let name = args
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing 'name'"))?;
    let mut cmd = if cfg!(windows) {
        let mut c = Command::new("sc");
        c.args(["query", name]);
        c
    } else {
        let mut c = Command::new("sh");
        c.args([
            "-c",
            &format!("systemctl status {name} --no-pager 2>/dev/null || rc-service {name} status 2>/dev/null"),
        ]);
        c
    };
    hide_console(&mut cmd);
    let out = cmd.output().await?;
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

pub async fn bridge_status(ctx: &ToolContext) -> Result<String> {
    Ok(serde_json::to_string_pretty(&json!({
        "service": "DCP",
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "hostname": System::host_name(),
        "scope": ctx.scope.slug().unwrap_or("global"),
        "base_dir": ctx.scope.base_dir().display().to_string(),
        "sensitive_mode": ctx.sensitive_mode,
        "read_only": ctx.read_only,
    }))?)
}

pub async fn bridge_logs(ctx: &ToolContext, args: &Value) -> Result<String> {
    let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(30) as usize;
    let audit = AuditLog::new(&ctx.data_dir);
    Ok(serde_json::to_string_pretty(&audit.recent(limit.min(200)).await)?)
}

async fn run_simple(
    cwd: &Path,
    command: &str,
    timeout_secs: u64,
    mode: SensitiveMode,
) -> Result<String> {
    let mut cmd = if cfg!(windows) {
        let mut c = Command::new("cmd");
        c.args(["/C", command]);
        c
    } else {
        let mut c = Command::new("sh");
        c.args(["-c", command]);
        c
    };
    cmd.current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    hide_console(&mut cmd);
    let out = tokio::time::timeout(Duration::from_secs(timeout_secs), cmd.output())
        .await
        .map_err(|_| anyhow!("command timed out after {timeout_secs}s"))??;
    let mut combined = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !stderr.is_empty() {
        combined.push('\n');
        combined.push_str(&stderr);
    }
    let (bounded, _) = truncate_utf8(&combined, 128 * 1024);
    let safe = if mode == SensitiveMode::Strict {
        redact_secrets(&bounded)
    } else {
        bounded
    };
    Ok(format!("exit={}\n{safe}", out.status.code().unwrap_or(-1)))
}
