use chrono::{DateTime, Utc};
use dcp_core::TunnelMode;
use serde::{Deserialize, Serialize};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command as AsyncCommand};
use tokio::sync::{watch, RwLock};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelStatus {
    pub mode: TunnelMode,
    pub connected: bool,
    pub public_url: Option<String>,
    pub last_error: Option<String>,
    pub reconnect_attempts: u64,
    pub wake_events: u64,
    pub updated_at: DateTime<Utc>,
}

impl Default for TunnelStatus {
    fn default() -> Self {
        Self {
            mode: TunnelMode::Local,
            connected: true,
            public_url: None,
            last_error: None,
            reconnect_attempts: 0,
            wake_events: 0,
            updated_at: Utc::now(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DependencyStatus {
    pub name: String,
    pub installed: bool,
    pub install_hint: String,
}

pub fn check_dependency(name: &str) -> DependencyStatus {
    let mut cmd = Command::new(name);
    cmd.arg("--version");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let installed = cmd
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    let install_hint = match (name, std::env::consts::OS) {
        ("cloudflared", "windows") => "winget install --id Cloudflare.cloudflared".to_string(),
        ("cloudflared", "linux") => "apk add cloudflared  # Alpine  OR download cloudflared-linux-amd64".to_string(),
        ("ngrok", "windows") => "winget install --id Ngrok.Ngrok".to_string(),
        ("ngrok", "linux") => "Download ngrok-v3-stable-linux-amd64.tgz and move to /usr/local/bin/ngrok".to_string(),
        _ => format!("Install `{name}` and make sure it is on PATH."),
    };

    DependencyStatus {
        name: name.to_string(),
        installed,
        install_hint,
    }
}

pub async fn install_dependency(name: &str) -> anyhow::Result<String> {
    if check_dependency(name).installed {
        return Ok(format!("{name} is already installed."));
    }
    if cfg!(windows) {
        let pkg_id = match name {
            "cloudflared" => "Cloudflare.cloudflared",
            "ngrok" => "Ngrok.Ngrok",
            _ => return Err(anyhow::anyhow!("unsupported dependency: {name}")),
        };
        let mut cmd = AsyncCommand::new("winget");
        cmd.args([
            "install",
            "--id",
            pkg_id,
            "--accept-source-agreements",
            "--accept-package-agreements",
            "--silent",
        ]);
        hide_console(&mut cmd);
        let out = cmd.output().await?;
        if out.status.success() {
            Ok(format!("Installed {name} via winget."))
        } else {
            let err = String::from_utf8_lossy(&out.stderr);
            Err(anyhow::anyhow!("winget install failed: {err}"))
        }
    } else if cfg!(target_os = "linux") {
        let arch = if cfg!(target_arch = "aarch64") { "arm64" } else { "amd64" };
        let script = match name {
            "cloudflared" => format!(
                "set -e; DEST=/usr/local/bin/cloudflared; [ -w /usr/local/bin ] || DEST=\"$HOME/.local/bin/cloudflared\"; mkdir -p \"$(dirname \"$DEST\")\"; curl -fsSL \"https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-{arch}\" -o \"$DEST\" && chmod +x \"$DEST\""
            ),
            "ngrok" => format!(
                "set -e; DEST=/usr/local/bin/ngrok; [ -w /usr/local/bin ] || DEST=\"$HOME/.local/bin/ngrok\"; mkdir -p \"$(dirname \"$DEST\")\"; TMP=$(mktemp -d); curl -fsSL \"https://bin.equinox.io/c/bNyj1mQVY4c/ngrok-v3-stable-linux-{arch}.tgz\" -o \"$TMP/n.tgz\" && tar -xzf \"$TMP/n.tgz\" -C \"$TMP\" && mv \"$TMP/ngrok\" \"$DEST\" && chmod +x \"$DEST\" && rm -rf \"$TMP\""
            ),
            _ => return Err(anyhow::anyhow!("unsupported dependency: {name}")),
        };
        let out = AsyncCommand::new("sh").args(["-c", &script]).output().await?;
        if out.status.success() {
            Ok(format!("Installed {name} for linux-{arch}."))
        } else {
            let err = String::from_utf8_lossy(&out.stderr);
            Err(anyhow::anyhow!("Linux install failed: {err}"))
        }
    } else if cfg!(target_os = "macos") {
        let formula = match name {
            "cloudflared" => "cloudflared",
            "ngrok" => "ngrok/ngrok/ngrok",
            _ => return Err(anyhow::anyhow!("unsupported dependency: {name}")),
        };
        let out = AsyncCommand::new("brew").args(["install", formula]).output().await?;
        if out.status.success() {
            Ok(format!("Installed {name} via Homebrew."))
        } else {
            let err = String::from_utf8_lossy(&out.stderr);
            Err(anyhow::anyhow!("brew install failed: {err}"))
        }
    } else {
        let hint = check_dependency(name).install_hint;
        Err(anyhow::anyhow!(
            "Auto-install unsupported on {}. {hint}",
            std::env::consts::OS
        ))
    }
}

#[derive(Debug, Clone)]
pub struct SupervisorParams {
    pub mode: TunnelMode,
    pub mcp_port: u16,
    pub retry_interval_secs: u64,
    pub cloudflared_path: Option<String>,
    pub cloudflare_tunnel_token: Option<String>,
    pub configured_public_url: Option<String>,
    pub ngrok_path: Option<String>,
    pub ngrok_authtoken: Option<String>,
    pub ngrok_domain: Option<String>,
}

/// Runs a 24x7 tunnel supervisor with a configurable retry loop (default 5s)
/// and monotonic-vs-wall-clock sleep/wake detection.
pub fn spawn_supervisor(
    params: SupervisorParams,
    status: Arc<RwLock<TunnelStatus>>,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let retry = Duration::from_secs(params.retry_interval_secs.max(5));

        if params.mode == TunnelMode::Local {
            {
                let mut s = status.write().await;
                s.mode = TunnelMode::Local;
                s.connected = true;
                s.public_url = Some(format!("http://127.0.0.1:{}/dcp", params.mcp_port));
                s.last_error = None;
                s.updated_at = Utc::now();
            }
            let _ = shutdown.changed().await;
            return;
        }

        // Sleep/wake detector: if wall clock jumps significantly beyond monotonic elapsed,
        // the machine resumed from sleep/hibernate.
        let mut last_mono = Instant::now();
        let mut last_wall = SystemTime::now();
        let mut attempts: u64 = 0;

        loop {
            if *shutdown.borrow() {
                break;
            }

            {
                let mut s = status.write().await;
                s.mode = params.mode;
                s.connected = false;
                s.reconnect_attempts = attempts;
                s.updated_at = Utc::now();
            }

            let spawn_res = match params.mode {
                TunnelMode::CloudflareQuick => {
                    start_cloudflared_quick(&params, Arc::clone(&status)).await
                }
                TunnelMode::CloudflareNamed => {
                    start_cloudflared_named(&params, Arc::clone(&status)).await
                }
                TunnelMode::Ngrok => start_ngrok(&params, Arc::clone(&status)).await,
                TunnelMode::Local => unreachable!(),
            };

            match spawn_res {
                Ok(mut child) => {
                    let mut tick = tokio::time::interval(Duration::from_secs(5));
                    loop {
                        tokio::select! {
                            _ = shutdown.changed() => {
                                let _ = child.kill().await;
                                return;
                            }
                            res = child.wait() => {
                                let err = match res {
                                    Ok(st) => format!("tunnel exited ({st})"),
                                    Err(e) => format!("tunnel wait error: {e}"),
                                };
                                tracing::warn!("{err}; retrying in {}s", retry.as_secs());
                                let mut s = status.write().await;
                                s.connected = false;
                                s.last_error = Some(err);
                                s.updated_at = Utc::now();
                                break;
                            }
                            _ = tick.tick() => {
                                let mono_delta = last_mono.elapsed();
                                let wall_delta = last_wall.elapsed().unwrap_or(mono_delta);
                                last_mono = Instant::now();
                                last_wall = SystemTime::now();

                                if wall_delta > mono_delta + Duration::from_secs(15) {
                                    tracing::info!("System wake detected (clock jump {:?}); restarting tunnel", wall_delta);
                                    {
                                        let mut s = status.write().await;
                                        s.wake_events += 1;
                                        s.connected = false;
                                        s.last_error = Some("Resumed from sleep; reconnecting".into());
                                        s.updated_at = Utc::now();
                                    }
                                    let _ = child.kill().await;
                                    break;
                                }
                            }
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!("tunnel start failed: {err}; retrying in {}s", retry.as_secs());
                    let mut s = status.write().await;
                    s.connected = false;
                    s.last_error = Some(err.to_string());
                    s.updated_at = Utc::now();
                }
            }

            attempts += 1;
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = tokio::time::sleep(retry) => {}
            }
        }
    })
}

fn hide_console(cmd: &mut AsyncCommand) {
    #[cfg(windows)]
    {
        // CREATE_NO_WINDOW: prevents cloudflared/ngrok from flashing a black terminal
        cmd.creation_flags(0x0800_0000);
    }
    let _ = cmd;
}

async fn start_cloudflared_quick(
    params: &SupervisorParams,
    status: Arc<RwLock<TunnelStatus>>,
) -> anyhow::Result<Child> {
    let bin = params.cloudflared_path.as_deref().unwrap_or("cloudflared");
    let local_url = format!("http://127.0.0.1:{}", params.mcp_port);
    let mut cmd = AsyncCommand::new(bin);
    cmd.args(["tunnel", "--url", &local_url, "--no-autoupdate"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    hide_console(&mut cmd);
    let mut child = cmd.spawn()?;

    if let Some(stderr) = child.stderr.take() {
        let status_clone = Arc::clone(&status);
        tokio::spawn(async move {
            let re = regex::Regex::new(r"https://[a-z0-9-]+\.trycloudflare\.com").unwrap();
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if let Some(m) = re.find(&line) {
                    let mut s = status_clone.write().await;
                    s.public_url = Some(format!("{}/dcp", m.as_str()));
                    s.connected = true;
                    s.last_error = None;
                    s.updated_at = Utc::now();
                    tracing::info!("Cloudflare Quick Tunnel ready: {}/dcp", m.as_str());
                }
            }
        });
    }

    Ok(child)
}

async fn start_cloudflared_named(
    params: &SupervisorParams,
    status: Arc<RwLock<TunnelStatus>>,
) -> anyhow::Result<Child> {
    let bin = params.cloudflared_path.as_deref().unwrap_or("cloudflared");
    let token = params
        .cloudflare_tunnel_token
        .as_deref()
        .filter(|t| !t.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("cloudflare_tunnel_token is required for cloudflare-named mode"))?;

    let mut cmd = AsyncCommand::new(bin);
    cmd.args(["tunnel", "--no-autoupdate", "run", "--token", token])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    hide_console(&mut cmd);
    let mut child = cmd.spawn()?;

    let public_url = params
        .configured_public_url
        .clone()
        .map(|u| format!("{}/dcp", u.trim_end_matches('/')));

    if let Some(stderr) = child.stderr.take() {
        let status_clone = Arc::clone(&status);
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if line.to_lowercase().contains("registered tunnel connection") {
                    let mut s = status_clone.write().await;
                    s.connected = true;
                    s.public_url = public_url.clone();
                    s.last_error = None;
                    s.updated_at = Utc::now();
                    tracing::info!("Cloudflare Named Tunnel connected");
                }
            }
        });
    }

    Ok(child)
}

async fn start_ngrok(
    params: &SupervisorParams,
    status: Arc<RwLock<TunnelStatus>>,
) -> anyhow::Result<Child> {
    let bin = params.ngrok_path.as_deref().unwrap_or("ngrok");
    let mut args = vec!["http".to_string(), params.mcp_port.to_string(), "--log=stdout".to_string()];
    if let Some(domain) = &params.ngrok_domain {
        if !domain.trim().is_empty() {
            args.push(format!("--domain={}", domain.trim()));
        }
    }

    let mut cmd = AsyncCommand::new(bin);
    cmd.args(&args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    hide_console(&mut cmd);
    if let Some(tok) = params
        .ngrok_authtoken
        .as_deref()
        .filter(|t| !t.trim().is_empty())
    {
        cmd.env("NGROK_AUTHTOKEN", tok.trim());
    }
    let mut child = cmd.spawn()?;

    if let Some(stdout) = child.stdout.take() {
        let status_clone = Arc::clone(&status);
        tokio::spawn(async move {
            let re = regex::Regex::new(r"url=(https://[^\s]+)").unwrap();
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if let Some(cap) = re.captures(&line) {
                    let base = cap[1].trim_end_matches('/');
                    let mut s = status_clone.write().await;
                    s.public_url = Some(format!("{base}/dcp"));
                    s.connected = true;
                    s.last_error = None;
                    s.updated_at = Utc::now();
                    tracing::info!("ngrok tunnel ready: {base}/dcp");
                }
            }
        });
    }

    Ok(child)
}
