use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const DEFAULT_ADMIN_PORT: u16 = 5555;
pub const DEFAULT_MCP_PORT: u16 = 55555;
pub const DEFAULT_RETRY_SECS: u64 = 5;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum SensitiveMode {
    /// Block/redact .env*, private keys, .ssh, and secret env dumps.
    Strict,
    /// Full raw access ("I don't care" mode). Authentication remains enforced.
    #[default]
    Idc,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum TunnelMode {
    #[default]
    Local,
    CloudflareQuick,
    CloudflareNamed,
    Ngrok,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DcpConfig {
    pub bind: String,
    pub admin_port: u16,
    pub mcp_port: u16,
    /// Mount login-gated Admin UI under `/ui` on the MCP port for single-URL tunnels.
    pub expose_ui: bool,
    /// Default root directory for `/mcp` (defaults to user home dir; allows cross-partition paths).
    pub default_root: PathBuf,
    /// Allow `/mcp` to read/write outside `default_root` (other drives/partitions).
    pub allow_all_partitions: bool,
    /// Always-accept (turbo) execution without blocking approval modals.
    pub auto_accept: bool,
    /// Global sensitive file/command mode (`strict` or `idc`).
    pub sensitive_mode: SensitiveMode,
    /// Reconnect / retry interval in seconds for tunnels and watchdogs.
    pub retry_interval_secs: u64,
    /// Opt-in stay-awake toggle to resist OS sleep while daemon is running.
    pub keep_awake: bool,
    /// Auto-prune audit logs older than N days (0 = keep forever).
    pub audit_retention_days: u32,
    /// Start background `dcp.exe` daemon on Windows login.
    pub start_on_login: bool,
    /// Open `dcp-web.exe` dashboard window on Windows login.
    pub open_ui_on_login: bool,
    /// Active built-in tool profile for `/dcp` and `/dcp/d/{slug}` (`coding`, `ops`, `db`, `desktop`, `full`).
    pub default_profile: String,
    /// Optional explicit blocklist of MCP tool names.
    pub blocked_tools: Vec<String>,
    /// Data directory for encrypted secrets, OAuth state, project context, and audit logs.
    pub data_dir: PathBuf,
    /// Named folder/repo aliases served at `/mcp/d/{slug}` (hard-jailed).
    pub routes: BTreeMap<String, RouteConfig>,
    /// Named policy profiles served at `/mcp/p/{profile}`.
    pub profiles: BTreeMap<String, ProfileConfig>,
    pub tunnel: TunnelConfig,
    pub auth: AuthConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteConfig {
    pub path: PathBuf,
    #[serde(default)]
    pub sensitive_mode: Option<SensitiveMode>,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProfileConfig {
    #[serde(default)]
    pub sensitive_mode: Option<SensitiveMode>,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub blocked_tools: Vec<String>,
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    #[serde(default)]
    pub root: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TunnelConfig {
    pub mode: TunnelMode,
    /// Optional explicit path to `cloudflared` binary.
    pub cloudflared_path: Option<String>,
    /// Cloudflare Named Tunnel token (stored encrypted in secret store in production).
    pub cloudflare_tunnel_token_env: Option<String>,
    /// Public permanent hostname (e.g. `https://pc.example.com`).
    pub public_url: Option<String>,
    /// Optional explicit path to `ngrok` binary.
    pub ngrok_path: Option<String>,
    /// Optional reserved ngrok static domain (e.g. `my-device.ngrok-free.app`).
    pub ngrok_domain: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthConfig {
    pub require_auth: bool,
    /// Allowlisted Google account emails for Google OAuth login.
    pub google_allowed_emails: Vec<String>,
    /// Allowlisted Discord user IDs for Discord OAuth login.
    pub discord_allowed_ids: Vec<String>,
    /// Configured username for local Argon2id password login.
    pub local_username: Option<String>,
    pub google_enabled: bool,
    pub discord_enabled: bool,
    pub password_enabled: bool,
}

impl Default for TunnelConfig {
    fn default() -> Self {
        Self {
            mode: TunnelMode::Local,
            cloudflared_path: None,
            cloudflare_tunnel_token_env: None,
            public_url: None,
            ngrok_path: None,
            ngrok_domain: None,
        }
    }
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            require_auth: true,
            google_allowed_emails: Vec::new(),
            discord_allowed_ids: Vec::new(),
            local_username: None,
            google_enabled: false,
            discord_enabled: false,
            password_enabled: false,
        }
    }
}

impl Default for DcpConfig {
    fn default() -> Self {
        let default_root = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        let data_dir = default_data_dir();
        Self {
            bind: "127.0.0.1".to_string(),
            admin_port: DEFAULT_ADMIN_PORT,
            mcp_port: DEFAULT_MCP_PORT,
            expose_ui: false,
            default_root,
            allow_all_partitions: true,
            auto_accept: true,
            sensitive_mode: SensitiveMode::Idc,
            retry_interval_secs: DEFAULT_RETRY_SECS,
            keep_awake: false,
            audit_retention_days: 0,
            start_on_login: true,
            open_ui_on_login: false,
            default_profile: "full".to_string(),
            blocked_tools: Vec::new(),
            data_dir,
            routes: BTreeMap::new(),
            profiles: BTreeMap::new(),
            tunnel: TunnelConfig::default(),
            auth: AuthConfig::default(),
        }
    }
}

pub fn default_config_dir() -> PathBuf {
    dirs::config_dir()
        .map(|d| d.join("dcp"))
        .unwrap_or_else(|| PathBuf::from(".dcp"))
}

pub fn default_data_dir() -> PathBuf {
    dirs::data_local_dir()
        .map(|d| d.join("dcp"))
        .unwrap_or_else(|| PathBuf::from(".dcp-data"))
}

pub fn default_config_path() -> PathBuf {
    default_config_dir().join("config.toml")
}

impl DcpConfig {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(path)?;
        let cfg: DcpConfig = toml::from_str(&raw)?;
        Ok(cfg)
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let raw = toml::to_string_pretty(self)?;
        std::fs::write(path, raw)?;
        Ok(())
    }

    pub fn effective_sensitive_mode(&self, route_slug: Option<&str>) -> SensitiveMode {
        if let Some(slug) = route_slug {
            if let Some(route) = self.routes.get(slug) {
                if let Some(mode) = route.sensitive_mode {
                    return mode;
                }
            }
            if let Some(profile) = self.profiles.get(slug) {
                if let Some(mode) = profile.sensitive_mode {
                    return mode;
                }
            }
        }
        self.sensitive_mode
    }
}
