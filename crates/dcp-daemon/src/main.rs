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
    Status,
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
            println!("Config: {}", config_path.display());
            println!("  Admin UI : http://{}:{}", cfg.bind, cfg.admin_port);
            println!("  MCP      : http://{}:{}/mcp", cfg.bind, cfg.mcp_port);
            println!("  Tunnel   : {:?}", cfg.tunnel.mode);
            println!("  Mode     : {:?}", cfg.sensitive_mode);
            println!("  Routes   : {}", cfg.routes.len());
            for (slug, r) in &cfg.routes {
                println!("    /mcp/d/{slug} -> {}", r.path.display());
            }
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
                if (download || auto_install) && (!auto_install || check.update_available) {
                    let filename = asset.url.rsplit('/').next().unwrap_or("dcp-update.bin");
                    let dest = cfg.data_dir.join("updates").join(filename);
                    println!("Downloading & verifying...");
                    let verified = updater::download_and_verify(asset, &dest).await?;
                    println!("Verified SHA-256: {verified}");
                    println!("Saved to: {}", dest.display());
                    #[cfg(windows)]
                    if auto_install && dest.extension().and_then(|s| s.to_str()) == Some("exe") {
                        use std::os::windows::process::CommandExt;
                        let _ = std::process::Command::new(&dest)
                            .args(["/SILENT"])
                            .creation_flags(0x0000_0008)
                            .spawn();
                        std::process::exit(10);
                    }
                }
            } else {
                println!("No release artifact found for {}", check.platform_key);
            }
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
