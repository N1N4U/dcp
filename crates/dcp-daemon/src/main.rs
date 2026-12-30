mod admin_http;
mod mcp_http;
mod state;
mod updater;

use anyhow::Result;
use clap::{Parser, Subcommand};
use dcp_auth::{parse_ttl, AuthStore};
use dcp_core::{
    default_config_path, DcpConfig, RouteConfig, SensitiveMode, TunnelMode, DEFAULT_ADMIN_PORT,
    DEFAULT_MCP_PORT,
};
use dcp_tunnel::check_dependency;
use state::AppState;
use std::net::SocketAddr;
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "dcp", version, about = "DCP — Device Control Protocol (powered by MCP)")]
struct Cli {
    /// Override config.toml path
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the DCP daemon (MCP + Auth on mcp_port, Admin UI on admin_port)
    Start,
    /// Stop the DCP service and disable auto-start on boot
    Stop,
    /// Restart the DCP service
    Restart,
    /// Initialize config.toml and check tunnel dependencies
    Init {
        #[arg(long, default_value_t = DEFAULT_ADMIN_PORT)]
        admin_port: u16,
        #[arg(long, default_value_t = DEFAULT_MCP_PORT)]
        mcp_port: u16,
        /// Tunnel mode: local | cloudflare-quick | cloudflare-named | ngrok
        #[arg(long, default_value = "local")]
        tunnel: String,
        /// Mount login-gated Admin UI at /ui on the MCP port
        #[arg(long, default_value_t = false)]
        expose_ui: bool,
    },
    /// Show current config, routes, and tunnel dependency status
    #[command(alias = "s")]
    Status,
    /// Manage API keys (create, remove, list names only)
    #[command(alias = "a")]
    Api {
        #[command(subcommand)]
        action: ApiCmd,
    },
    /// Configure or switch tunnel mode and tokens
    #[command(alias = "t")]
    Tunnel {
        #[command(subcommand)]
        action: Option<TunnelCmd>,
    },
    /// Print the active MCP endpoint URL
    Url,
    /// Show recent daemon logs
    #[command(alias = "logs")]
    Log,
    /// Show recent API / MCP tool communication history
    #[command(alias = "h")]
    History,
    /// View or update core daemon settings
    #[command(alias = "se")]
    Settings {
        #[arg(long)]
        mcp_port: Option<u16>,
        #[arg(long)]
        admin_port: Option<u16>,
        #[arg(long)]
        bind: Option<String>,
    },
    /// Manage persisted encrypted API keys
    Key {
        #[command(subcommand)]
        action: KeyCmd,
    },
    /// Manage /mcp/d/{slug} repo-jailed routes
    Route {
        #[command(subcommand)]
        action: RouteCmd,
    },
    /// Manage auth credentials
    Auth {
        #[command(subcommand)]
        action: AuthCmd,
    },
    /// Check or download verified updates from GitHub Releases latest.json
    #[command(alias = "u")]
    Update {
        /// Download and verify SHA-256 into data_dir/updates
        #[arg(long)]
        download: bool,
        /// Check, download, verify SHA-256, and silently install if newer (returns exit 10 when updating)
        #[arg(long)]
        auto_install: bool,
    },
}

#[derive(Subcommand)]
enum ApiCmd {
    /// Create a new API key with a label
    Create {
        name: String,
        #[arg(long, default_value = "*")]
        scope: String,
        #[arg(long, default_value = "never")]
        ttl: String,
    },
    /// Remove an API key by name (label) or ID
    Remove { name: String },
    /// List API key names (never prints raw keys)
    List,
}

#[derive(Subcommand)]
enum TunnelCmd {
    /// Configure a specific tunnel: c|cloudflared, tc|trycloudflare, n|ngrok, l|local
    Config { name: String },
}

#[derive(Subcommand)]
enum KeyCmd {
    /// Create a new API key (e.g. --ttl 10m or --ttl never)
    Create {
        #[arg(long, default_value = "default")]
        label: String,
        /// Scope: '*' for global /mcp or 'd/<slug>' for a specific repo
        #[arg(long, default_value = "*")]
        scope: String,
        /// Lifetime: 10m, 24h, 30d, or never
        #[arg(long, default_value = "never")]
        ttl: String,
    },
    /// List API keys (prefixes & metadata only)
    List,
    /// Revoke an API key by ID
    Revoke { id: String },
}

#[derive(Subcommand)]
enum RouteCmd {
    Add {
        slug: String,
        path: PathBuf,
        #[arg(long)]
        read_only: bool,
        #[arg(long)]
        idc: bool,
    },
    Remove {
        slug: String,
    },
    List,
}

#[derive(Subcommand)]
enum AuthCmd {
    /// Set or rotate local username + Argon2id password
    SetPassword { username: String, password: String },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_ansi(!cfg!(windows))
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let cli = Cli::parse();
    let config_path = cli.config.unwrap_or_else(default_config_path);
    let mut cfg = DcpConfig::load(&config_path)?;

    match cli.command {
        Commands::Init {
            admin_port,
            mcp_port,
            tunnel,
            expose_ui,
        } => {
            cfg.admin_port = admin_port;
            cfg.mcp_port = mcp_port;
            cfg.expose_ui = expose_ui;
            cfg.tunnel.mode = match tunnel.to_lowercase().as_str() {
                "cloudflare-quick" | "quick" => TunnelMode::CloudflareQuick,
                "cloudflare-named" | "cloudflared" | "named" => TunnelMode::CloudflareNamed,
                "ngrok" => TunnelMode::Ngrok,
                _ => TunnelMode::Local,
            };
            cfg.save(&config_path)?;
            let _ = AuthStore::open(&cfg.data_dir)?;

            println!("Initialized DCP config at {}", config_path.display());
            println!("  Admin UI port : {}", cfg.admin_port);
            println!("  MCP + Auth    : {}", cfg.mcp_port);
            println!("  Tunnel mode   : {:?}", cfg.tunnel.mode);

            for bin in ["cloudflared", "ngrok"] {
                let dep = check_dependency(bin);
                if dep.installed {
                    println!("  [ok] {bin} found on PATH");
                } else {
                    println!("  [missing] {bin} -> {}", dep.install_hint);
                }
            }
        }
        Commands::Status => {
            let mcp_url = cfg
                .tunnel
                .public_url
                .as_deref()
                .map(|u| format!("{}/dcp", u.trim_end_matches('/')))
                .unwrap_or_else(|| format!("http://{}:{}/dcp", cfg.bind, cfg.mcp_port));
            println!("Config  : {}", config_path.display());
            println!("MCP URL : {mcp_url}");
            println!("Admin   : http://{}:{}", cfg.bind, cfg.admin_port);
            println!("Tunnel  : {:?}", cfg.tunnel.mode);
            println!("Mode    : {:?}", cfg.sensitive_mode);
            for bin in ["cloudflared", "ngrok"] {
                let dep = check_dependency(bin);
                println!(
                    "  [{}] {bin}",
                    if dep.installed { "ok" } else { "missing" }
                );
            }
            if !cfg.routes.is_empty() {
                println!("Routes  : {}", cfg.routes.len());
                for (slug, r) in &cfg.routes {
                    println!("  /mcp/d/{slug} -> {}", r.path.display());
                }
            }
            if let Ok(check) = updater::check_for_update().await {
                println!("Version : {}", check.current_version);
                if check.update_available {
                    println!("Update  : {} available (run `dcp update`)", check.latest_version);
                } else {
                    println!("Update  : up to date ({})", check.latest_version);
                }
            }
        }
        Commands::Api { action } => {
            let auth = AuthStore::open(&cfg.data_dir)?;
            match action {
                ApiCmd::Create { name, scope, ttl } => {
                    let dur = parse_ttl(&ttl)?;
                    let (raw, meta) = auth.create_api_key(name, scope, dur).await?;
                    println!("Name  : {}", meta.label);
                    println!("ID    : {}", meta.id);
                    println!("Scope : {}", meta.scope);
                    println!("TTL   : {ttl}");
                    println!("KEY   : {raw}");
                    println!("(Save this key now — it will not be shown again.)");
                }
                ApiCmd::Remove { name } => {
                    let keys = auth.list_api_keys().await;
                    let target = keys.into_iter().find(|k| k.label == name || k.id == name);
                    match target {
                        Some(k) => {
                            let ok = auth.revoke_api_key(&k.id).await?;
                            println!("{}", if ok { "Removed." } else { "Key not found." });
                        }
                        None => println!("Key not found: {name}"),
                    }
                }
                ApiCmd::List => {
                    let keys = auth.list_api_keys().await;
                    if keys.is_empty() {
                        println!("No API keys found.");
                    } else {
                        for k in keys {
                            println!(
                                "{}  (id={}, scope={}, expires={:?})",
                                k.label, k.id, k.scope, k.expires_at
                            );
                        }
                    }
                }
            }
        }
        Commands::Tunnel { action } => {
            use std::io::{self, Write};
            let auth = AuthStore::open(&cfg.data_dir)?;
            match action {
                None => {
                    println!("Current tunnel mode: {:?}", cfg.tunnel.mode);
                    println!();
                    println!("  1) local          (l)  — Local / LAN only");
                    println!("  2) trycloudflare  (tc) — Temporary HTTPS (no token)");
                    println!("  3) cloudflared    (c)  — Permanent domain (token + domain)");
                    println!("  4) ngrok          (n)  — ngrok tunnel (token)");
                    print!("\nSelect [1-4]: ");
                    io::stdout().flush()?;
                    let mut input = String::new();
                    io::stdin().read_line(&mut input)?;
                    match input.trim() {
                        "1" | "l" | "local" => cfg.tunnel.mode = TunnelMode::Local,
                        "2" | "tc" | "trycloudflare" | "cloudflare-quick" => {
                            cfg.tunnel.mode = TunnelMode::CloudflareQuick
                        }
                        "3" | "c" | "cloudflared" | "cloudflare-named" => {
                            cfg.tunnel.mode = TunnelMode::CloudflareNamed
                        }
                        "4" | "n" | "ngrok" => cfg.tunnel.mode = TunnelMode::Ngrok,
                        "" => {
                            println!("No change.");
                            return Ok(());
                        }
                        other => {
                            println!("Unknown option: {other}");
                            return Ok(());
                        }
                    }
                    cfg.save(&config_path)?;
                    println!("Tunnel mode set to {:?}. Restart DCP to apply.", cfg.tunnel.mode);
                }
                Some(TunnelCmd::Config { name }) => match name.to_lowercase().as_str() {
                    "c" | "cf" | "cloudflared" | "cloudflare-named" => {
                        print!("Public domain (e.g. https://hi.example.com): ");
                        io::stdout().flush()?;
                        let mut domain = String::new();
                        io::stdin().read_line(&mut domain)?;
                        let domain = domain.trim();
                        if !domain.is_empty() {
                            cfg.tunnel.public_url = Some(domain.to_string());
                        }
                        print!("Cloudflare Tunnel Token: ");
                        io::stdout().flush()?;
                        let mut token = String::new();
                        io::stdin().read_line(&mut token)?;
                        let token = token.trim();
                        if !token.is_empty() {
                            let mut secrets = auth.get_secrets().await;
                            secrets.cloudflare_tunnel_token = Some(token.to_string());
                            auth.update_secrets(secrets).await?;
                        }
                        cfg.tunnel.mode = TunnelMode::CloudflareNamed;
                        cfg.save(&config_path)?;
                        println!("Configured Cloudflared. Restarting DCP...");
                        #[cfg(target_os = "linux")]
                        {
                            let _ = std::process::Command::new("systemctl")
                                .args(["restart", "dcp"])
                                .status();
                        }
                    }
                    "n" | "ngrok" => {
                        print!("ngrok Authtoken: ");
                        io::stdout().flush()?;
                        let mut token = String::new();
                        io::stdin().read_line(&mut token)?;
                        let token = token.trim();
                        if !token.is_empty() {
                            let mut secrets = auth.get_secrets().await;
                            secrets.ngrok_authtoken = Some(token.to_string());
                            auth.update_secrets(secrets).await?;
                        }
                        print!("Optional static domain (leave blank for auto): ");
                        io::stdout().flush()?;
                        let mut domain = String::new();
                        io::stdin().read_line(&mut domain)?;
                        let domain = domain.trim();
                        cfg.tunnel.ngrok_domain = if domain.is_empty() {
                            None
                        } else {
                            Some(domain.to_string())
                        };
                        cfg.tunnel.mode = TunnelMode::Ngrok;
                        cfg.save(&config_path)?;
                        println!("Configured ngrok. Restarting DCP...");
                        #[cfg(target_os = "linux")]
                        {
                            let _ = std::process::Command::new("systemctl")
                                .args(["restart", "dcp"])
                                .status();
                        }
                    }
                    "tc" | "trycloudflare" | "cloudflare-quick" => {
                        cfg.tunnel.mode = TunnelMode::CloudflareQuick;
                        cfg.save(&config_path)?;
                        println!("Configured trycloudflare (no token needed). Restart DCP to apply.");
                    }
                    "l" | "local" => {
                        cfg.tunnel.mode = TunnelMode::Local;
                        cfg.save(&config_path)?;
                        println!("Configured local mode (no token needed). Restart DCP to apply.");
                    }
                    other => {
                        println!("Unknown tunnel '{other}'. Use: c | tc | n | l");
                    }
                },
            }
        }
        Commands::Url => {
            let mcp_url = cfg
                .tunnel
                .public_url
                .as_deref()
                .map(|u| format!("{}/dcp", u.trim_end_matches('/')))
                .unwrap_or_else(|| format!("http://{}:{}/dcp", cfg.bind, cfg.mcp_port));
            println!("{mcp_url}");
        }
        Commands::Log => {
            #[cfg(target_os = "linux")]
            {
                let status = std::process::Command::new("journalctl")
                    .args(["-u", "dcp", "-n", "50", "--no-pager"])
                    .status();
                if status.is_err() {
                    println!("No journalctl logs available. Check {}", cfg.data_dir.join("audit.jsonl").display());
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                println!("Logs file: {}", cfg.data_dir.join("audit.jsonl").display());
            }
        }
        Commands::History => {
            let audit_path = cfg.data_dir.join("audit.jsonl");
            match std::fs::read_to_string(&audit_path) {
                Ok(content) => {
                    let lines: Vec<&str> = content.lines().collect();
                    let start = lines.len().saturating_sub(25);
                    if lines.is_empty() {
                        println!("No history yet.");
                    } else {
                        for line in &lines[start..] {
                            println!("{line}");
                        }
                    }
                }
                Err(_) => println!("No history found at {}", audit_path.display()),
            }
        }
        Commands::Settings {
            mcp_port,
            admin_port,
            bind,
        } => {
            let mut changed = false;
            if let Some(p) = mcp_port {
                cfg.mcp_port = p;
                changed = true;
            }
            if let Some(p) = admin_port {
                cfg.admin_port = p;
                changed = true;
            }
            if let Some(b) = bind {
                cfg.bind = b;
                changed = true;
            }
            if changed {
                cfg.save(&config_path)?;
                println!("Settings saved. Restart DCP to apply.");
            }
            println!("  bind       : {}", cfg.bind);
            println!("  mcp_port   : {}", cfg.mcp_port);
            println!("  admin_port : {}", cfg.admin_port);
            println!("  expose_ui  : {}", cfg.expose_ui);
        }
        Commands::Key { action } => {
            let auth = AuthStore::open(&cfg.data_dir)?;
            match action {
                KeyCmd::Create { label, scope, ttl } => {
                    let dur = parse_ttl(&ttl)?;
                    let (raw, meta) = auth.create_api_key(label, scope, dur).await?;
                    println!("ID    : {}", meta.id);
                    println!("Scope : {}", meta.scope);
                    println!("TTL   : {ttl}");
                    println!("KEY   : {raw}");
                    println!("(Save this key now — only its Argon2id hash is persisted.)");
                }
                KeyCmd::List => {
                    for k in auth.list_api_keys().await {
                        println!(
                            "{}  {}  scope={}  label={}  expires={:?}",
                            k.id, k.prefix, k.scope, k.label, k.expires_at
                        );
                    }
                }
                KeyCmd::Revoke { id } => {
                    let ok = auth.revoke_api_key(&id).await?;
                    println!("{}", if ok { "Revoked." } else { "Key not found." });
                }
            }
        }
        Commands::Route { action } => match action {
            RouteCmd::Add {
                slug,
                path,
                read_only,
                idc,
            } => {
                cfg.routes.insert(
                    slug.clone(),
                    RouteConfig {
                        path: path.clone(),
                        sensitive_mode: if idc { Some(SensitiveMode::Idc) } else { None },
                        read_only,
                        description: None,
                    },
                );
                cfg.save(&config_path)?;
                println!("Added /mcp/d/{slug} -> {}", path.display());
            }
            RouteCmd::Remove { slug } => {
                cfg.routes.remove(&slug);
                cfg.save(&config_path)?;
                println!("Removed /mcp/d/{slug}");
            }
            RouteCmd::List => {
                for (slug, r) in &cfg.routes {
                    println!(
                        "/mcp/d/{slug} -> {} (read_only={}, mode={:?})",
                        r.path.display(),
                        r.read_only,
                        r.sensitive_mode
                    );
                }
            }
        },
        Commands::Auth { action } => {
            let auth = AuthStore::open(&cfg.data_dir)?;
            match action {
                AuthCmd::SetPassword { username, password } => {
                    auth.set_local_password(username.clone(), &password).await?;
                    cfg.auth.local_username = Some(username);
                    cfg.auth.password_enabled = true;
                    cfg.save(&config_path)?;
                    println!("Password updated (Argon2id hashed in encrypted vault).");
                }
            }
        }
        Commands::Update {
            download,
            auto_install,
        } => {
            let check = updater::check_for_update().await?;
            println!("Current : {}", check.current_version);
            println!("Latest  : {} ({})", check.latest_version, check.tag);
            println!("Platform: {}", check.platform_key);
            if let Some(asset) = &check.asset {
                println!("URL     : {}", asset.url);
                println!("SHA-256 : {}", asset.sha256);
                if !auto_install || check.update_available {
                    let filename = asset.url.rsplit('/').next().unwrap_or("dcp-update.bin");
                    let dest = cfg.data_dir.join("updates").join(filename);
                    println!("Downloading & verifying...");
                    let verified = updater::download_and_verify(asset, &dest).await?;
                    println!("Verified SHA-256: {verified}");
                    println!("Saved to: {}", dest.display());
                    let _ = download;
                    #[cfg(windows)]
                    if auto_install && dest.extension().and_then(|s| s.to_str()) == Some("exe") {
                        use std::os::windows::process::CommandExt;
                        let _ = std::process::Command::new(&dest)
                            .args(["/SILENT"])
                            .creation_flags(0x0000_0008)
                            .spawn();
                        std::process::exit(10);
                    }
                    #[cfg(target_os = "linux")]
                    if dest.extension().and_then(|s| s.to_str()) == Some("gz") {
                        if let Ok(cur_exe) = std::env::current_exe() {
                            let tmp_dir = cfg.data_dir.join("updates").join("extract");
                            let _ = std::fs::remove_dir_all(&tmp_dir);
                            let _ = std::fs::create_dir_all(&tmp_dir);
                            let ok = std::process::Command::new("tar")
                                .args(["-xzf", &dest.display().to_string(), "-C", &tmp_dir.display().to_string()])
                                .status()
                                .map(|s| s.success())
                                .unwrap_or(false);
                            if ok {
                                let new_bin = tmp_dir.join("dcp");
                                if new_bin.exists() && std::fs::copy(&new_bin, &cur_exe).is_ok() {
                                    println!("Updated {}. Restarting service if active...", cur_exe.display());
                                    let _ = std::process::Command::new("systemctl")
                                        .args(["restart", "dcp"])
                                        .status();
                                }
                            }
                            let _ = std::fs::remove_dir_all(&tmp_dir);
                        }
                    }
                }
            } else {
                println!("No release artifact found for {}", check.platform_key);
            }
        }
        Commands::Stop => {
            #[cfg(target_os = "linux")]
            {
                let ok = std::process::Command::new("systemctl")
                    .args(["disable", "--now", "dcp"])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if !ok {
                    let _ = std::process::Command::new("rc-service")
                        .args(["dcp", "stop"])
                        .status();
                    let _ = std::process::Command::new("rc-update")
                        .args(["del", "dcp", "default"])
                        .status();
                }
                println!("DCP stopped (will stay stopped across reboot).");
            }
            #[cfg(not(target_os = "linux"))]
            println!("Stop DCP from the system tray or Task Manager.");
        }
        Commands::Restart => {
            #[cfg(target_os = "linux")]
            {
                let ok = std::process::Command::new("systemctl")
                    .args(["restart", "dcp"])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if !ok {
                    let _ = std::process::Command::new("rc-service")
                        .args(["dcp", "restart"])
                        .status();
                }
                println!("DCP restarted.");
            }
            #[cfg(not(target_os = "linux"))]
            println!("Restart DCP from the system tray or dashboard.");
        }
        Commands::Start => {
            let auth = AuthStore::open(&cfg.data_dir)?;
            let bind_ip: std::net::IpAddr = cfg.bind.parse()?;
            let mcp_addr = SocketAddr::new(bind_ip, cfg.mcp_port);
            let admin_addr = SocketAddr::new(bind_ip, cfg.admin_port);
            let expose_ui = cfg.expose_ui;

            let state = AppState::new(config_path, cfg, auth);
            state.restart_tunnel().await;

            let mcp_router = mcp_http::build_mcp_router(std::sync::Arc::clone(&state), expose_ui);
            let admin_router = admin_http::build_admin_router(std::sync::Arc::clone(&state));

            let mcp_listener = tokio::net::TcpListener::bind(mcp_addr).await?;
            let admin_listener = tokio::net::TcpListener::bind(admin_addr).await?;

            tracing::info!("DCP MCP + Auth listening on http://{mcp_addr}/mcp");
            tracing::info!("DCP Admin UI listening on http://{admin_addr}");

            tokio::select! {
                r = axum::serve(mcp_listener, mcp_router) => { r?; }
                r = axum::serve(admin_listener, admin_router) => { r?; }
                _ = tokio::signal::ctrl_c() => {
                    tracing::info!("Shutting down DCP...");
                }
            }
        }
    }

    Ok(())
}
