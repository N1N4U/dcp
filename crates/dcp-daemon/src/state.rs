use chrono::{DateTime, Utc};
use dcp_auth::AuthStore;
use dcp_core::{AuditLog, DcpConfig};
use dcp_tunnel::{spawn_supervisor, SupervisorParams, TunnelStatus};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::{broadcast, watch, RwLock};

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct SessionInfo {
    pub scope_key: String,
    pub client_name: Option<String>,
    pub actor: String,
    pub created_at: DateTime<Utc>,
}

pub struct AppState {
    pub config_path: PathBuf,
    pub config: RwLock<DcpConfig>,
    pub auth: Arc<AuthStore>,
    pub audit: AuditLog,
    pub tunnel_status: Arc<RwLock<TunnelStatus>>,
    pub tunnel_shutdown: RwLock<Option<watch::Sender<bool>>>,
    pub sessions: RwLock<HashMap<String, SessionInfo>>,
    pub events: broadcast::Sender<String>,
    pub sys: tokio::sync::Mutex<sysinfo::System>,
    /// Random in-memory session token protecting Admin `/api/*` routes (never saved to disk).
    pub admin_token: String,
    pub started_at: DateTime<Utc>,
}

impl AppState {
    pub fn new(config_path: PathBuf, config: DcpConfig, auth: AuthStore) -> Arc<Self> {
        let audit = AuditLog::new(&config.data_dir);
        let (events, _) = broadcast::channel(128);
        let admin_token = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
        Arc::new(Self {
            config_path,
            config: RwLock::new(config),
            auth: Arc::new(auth),
            audit,
            tunnel_status: Arc::new(RwLock::new(TunnelStatus::default())),
            tunnel_shutdown: RwLock::new(None),
            sessions: RwLock::new(HashMap::new()),
            events,
            sys: tokio::sync::Mutex::new(sysinfo::System::new()),
            admin_token,
            started_at: Utc::now(),
        })
    }

    pub async fn stop_tunnel(&self) {
        if let Some(prev) = self.tunnel_shutdown.write().await.take() {
            let _ = prev.send(true);
        }
        let mut s = self.tunnel_status.write().await;
        s.connected = false;
        s.last_error = Some("Stopped by user".into());
        s.updated_at = Utc::now();
        drop(s);
        let _ = self.events.send("tunnel_stopped".to_string());
    }

    pub async fn restart_tunnel(&self) {
        if let Some(prev) = self.tunnel_shutdown.write().await.take() {
            let _ = prev.send(true);
        }
        let cfg = self.config.read().await.clone();
        let secrets = self.auth.get_secrets().await;
        let cf_token = secrets.cloudflare_tunnel_token.or_else(|| {
            cfg.tunnel
                .cloudflare_tunnel_token_env
                .as_deref()
                .and_then(|k| std::env::var(k).ok())
        });

        let (tx, rx) = watch::channel(false);
        *self.tunnel_shutdown.write().await = Some(tx);

        let params = SupervisorParams {
            mode: cfg.tunnel.mode,
            mcp_port: cfg.mcp_port,
            retry_interval_secs: cfg.retry_interval_secs,
            cloudflared_path: cfg.tunnel.cloudflared_path,
            cloudflare_tunnel_token: cf_token,
            configured_public_url: cfg.tunnel.public_url,
            ngrok_path: cfg.tunnel.ngrok_path,
            ngrok_authtoken: secrets.ngrok_authtoken,
            ngrok_domain: cfg.tunnel.ngrok_domain,
        };
        spawn_supervisor(params, Arc::clone(&self.tunnel_status), rx);
        let _ = self.events.send("tunnel_restart".to_string());
    }

    pub fn emit(&self, msg: impl Into<String>) {
        let _ = self.events.send(msg.into());
    }
}
