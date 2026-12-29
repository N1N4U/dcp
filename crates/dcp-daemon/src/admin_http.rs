use crate::state::AppState;
use axum::{
    extract::{Path, Request, State},
    http::{header, StatusCode, Uri},
    middleware::{self, Next},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    routing::{delete, get, post},
    Json, Router,
};
use chrono::Utc;
use dcp_auth::parse_ttl;
use dcp_core::{RouteConfig, SensitiveMode, TunnelMode};
use dcp_tunnel::{check_dependency, install_dependency};
use futures_util::stream::Stream;
use rust_embed::Embed;
use serde::Deserialize;
use serde_json::json;
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;
use tokio_stream::{wrappers::BroadcastStream, StreamExt};

#[derive(Embed)]
#[folder = "../../ui/dist"]
struct UiAssets;

pub fn build_ui_only_router() -> Router {
    Router::new().fallback(static_handler_bare)
}

pub fn build_admin_router(state: Arc<AppState>) -> Router {
    let api_router = Router::new()
        .route("/status", get(api_status))
        .route("/config", get(api_get_config).put(api_put_config))
        .route("/routes", get(api_list_routes).post(api_add_route))
        .route("/routes/{slug}", delete(api_delete_route))
        .route("/keys", get(api_list_keys).post(api_create_key))
        .route("/keys/{id}", delete(api_revoke_key))
        .route("/oauth/clients", get(api_oauth_clients))
        .route("/tunnel", get(api_tunnel_status))
        .route("/tunnel/configure", post(api_tunnel_configure))
        .route("/tunnel/check-deps", post(api_check_deps))
        .route("/tunnel/install-dep", post(api_install_dep))
        .route("/tunnel/stop", post(api_stop_tunnel))
        .route("/tunnel/restart", post(api_restart_tunnel))
        .route("/update/check", get(api_update_check))
        .route("/update/download", post(api_update_download))
        .route("/audit", get(api_audit))
        .route("/audit/clear", post(api_audit_clear))
        .route("/backup/export", get(api_backup_export))
        .route("/backup/restore", post(api_backup_restore))
        .route("/app/uninstall", post(api_app_uninstall))
        .route("/events", get(api_events))
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            require_admin_token,
        ))
        .with_state(Arc::clone(&state));

    Router::new()
        .nest("/api", api_router)
        .fallback(static_handler)
        .with_state(state)
}

async fn require_admin_token(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let expected = state.admin_token.as_bytes();
    let from_header = req
        .headers()
        .get("x-dcp-admin")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    let from_bearer = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim);
    let from_query = req.uri().query().and_then(|q| {
        q.split('&')
            .find_map(|pair| pair.strip_prefix("admin_token="))
    });

    let provided = from_header.or(from_bearer).or(from_query).unwrap_or("");
    let ok = provided.len() == expected.len()
        && provided
            .as_bytes()
            .iter()
            .zip(expected.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0;
    if !ok {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "ADMIN_AUTH_REQUIRED" })),
        )
            .into_response();
    }
    next.run(req).await
}

async fn static_handler_bare(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let target = if path.is_empty() { "index.html" } else { path };
    if let Some(content) = UiAssets::get(target).or_else(|| UiAssets::get("index.html")) {
        let mime = mime_guess::from_path(if UiAssets::get(target).is_some() {
            target
        } else {
            "index.html"
        })
        .first_or_octet_stream();
        return ([(header::CONTENT_TYPE, mime.as_ref())], content.data).into_response();
    }
    (StatusCode::NOT_FOUND, "UI bundle missing — build ui/").into_response()
}

async fn static_handler(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let target = if path.is_empty() { "index.html" } else { path };
    let is_html = target == "index.html" || UiAssets::get(target).is_none();

    if let Some(content) = UiAssets::get(target).or_else(|| UiAssets::get("index.html")) {
        if is_html {
            let raw = String::from_utf8_lossy(&content.data);
            let meta = format!(
                r#"<meta name="dcp-admin-token" content="{}" /></head>"#,
                state.admin_token
            );
            let injected = raw.replace("</head>", &meta);
            return (
                [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                injected,
            )
                .into_response();
        }
        let mime = mime_guess::from_path(target).first_or_octet_stream();
        return ([(header::CONTENT_TYPE, mime.as_ref())], content.data).into_response();
    }

    (StatusCode::NOT_FOUND, "UI bundle missing — build ui/").into_response()
}

async fn api_status(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let cfg = state.config.read().await.clone();
    let tunnel = state.tunnel_status.read().await.clone();
    let sessions: Vec<_> = state.sessions.read().await.values().cloned().collect();
    let uptime = (Utc::now() - state.started_at).num_seconds();

    let (ram_mb, cpu_pct) = {
        use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate};
        let pid = Pid::from_u32(std::process::id());
        let mut sys = state.sys.lock().await;
        sys.refresh_cpu_list(sysinfo::CpuRefreshKind::nothing());
        let cpus = sys.cpus().len().max(1) as f64;
        sys.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[pid]),
            true,
            ProcessRefreshKind::nothing().with_memory().with_cpu(),
        );
        if let Some(p) = sys.process(pid) {
            let mb = (p.memory() as f64) / (1024.0 * 1024.0);
            // Normalize per-core usage by logical CPU count to match Windows Task Manager (0-100%).
            let cpu = ((p.cpu_usage() as f64 / cpus).clamp(0.0, 100.0) * 100.0).round() / 100.0;
            ((mb * 10.0).round() / 10.0, cpu)
        } else {
            (0.0, 0.0)
        }
    };

    Json(json!({
        "name": "DCP",
        "full_name": "Device Control Protocol",
        "version": crate::updater::current_version(),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "hostname": sysinfo::System::host_name().unwrap_or_else(|| "this-pc".into()),
        "ram_mb": ram_mb,
        "cpu_pct": cpu_pct,
        "admin_port": cfg.admin_port,
        "mcp_port": cfg.mcp_port,
        "expose_ui": cfg.expose_ui,
        "sensitive_mode": cfg.sensitive_mode,
        "default_profile": cfg.default_profile,
        "auto_accept": cfg.auto_accept,
        "keep_awake": cfg.keep_awake,
        "audit_retention_days": cfg.audit_retention_days,
        "start_on_login": cfg.start_on_login,
        "open_ui_on_login": cfg.open_ui_on_login,
        "retry_interval_secs": cfg.retry_interval_secs,
        "default_root": cfg.default_root,
        "active_sessions": sessions.len(),
        "sessions": sessions,
        "uptime_secs": uptime,
        "tunnel": tunnel,
    }))
}

async fn api_get_config(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.config.read().await.clone())
}

#[derive(Deserialize)]
struct PatchConfig {
    sensitive_mode: Option<SensitiveMode>,
    default_profile: Option<String>,
    auto_accept: Option<bool>,
    expose_ui: Option<bool>,
    keep_awake: Option<bool>,
    audit_retention_days: Option<u32>,
    start_on_login: Option<bool>,
    open_ui_on_login: Option<bool>,
    admin_port: Option<u16>,
    mcp_port: Option<u16>,
    retry_interval_secs: Option<u64>,
    tunnel_mode: Option<TunnelMode>,
    public_url: Option<String>,
    ngrok_domain: Option<String>,
}

async fn api_put_config(
    State(state): State<Arc<AppState>>,
    Json(patch): Json<PatchConfig>,
) -> Response {
    let mut cfg = state.config.write().await;
    if let Some(m) = patch.sensitive_mode {
        cfg.sensitive_mode = m;
    }
    if let Some(p) = patch.default_profile {
        let p = p.trim().to_lowercase();
        if matches!(p.as_str(), "coding" | "ops" | "db" | "desktop" | "full") {
            cfg.default_profile = p;
        }
    }
    if let Some(v) = patch.auto_accept {
        cfg.auto_accept = v;
    }
    if let Some(v) = patch.expose_ui {
        cfg.expose_ui = v;
    }
    if let Some(v) = patch.keep_awake {
        cfg.keep_awake = v;
    }
    if let Some(v) = patch.audit_retention_days {
        cfg.audit_retention_days = v;
    }
    if let Some(v) = patch.admin_port {
        if v >= 1024 {
            cfg.admin_port = v;
        }
    }
    if let Some(v) = patch.mcp_port {
        if v >= 1024 {
            cfg.mcp_port = v;
        }
    }
    if let Some(v) = patch.start_on_login {
        cfg.start_on_login = v;
        apply_windows_autostart("DCP", "dcp.exe", "start", v);
    }
    if let Some(v) = patch.open_ui_on_login {
        cfg.open_ui_on_login = v;
        apply_windows_autostart("DCP-Web", "dcp-web.exe", "", v);
    }
    if let Some(v) = patch.retry_interval_secs {
        cfg.retry_interval_secs = v.max(5);
    }
    if let Some(m) = patch.tunnel_mode {
        cfg.tunnel.mode = m;
    }
    if let Some(u) = patch.public_url {
        cfg.tunnel.public_url = if u.trim().is_empty() { None } else { Some(u) };
    }
    if let Some(d) = patch.ngrok_domain {
        cfg.tunnel.ngrok_domain = if d.trim().is_empty() { None } else { Some(d) };
    }
    if let Err(e) = cfg.save(&state.config_path) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response();
    }
    let snapshot = cfg.clone();
    drop(cfg);
    state.emit("config_updated");
    Json(snapshot).into_response()
}

async fn api_list_routes(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.config.read().await.routes.clone())
}

#[derive(Deserialize)]
struct AddRouteBody {
    slug: String,
    path: String,
    sensitive_mode: Option<SensitiveMode>,
    #[serde(default)]
    read_only: bool,
    description: Option<String>,
}

async fn api_add_route(
    State(state): State<Arc<AppState>>,
    Json(body): Json<AddRouteBody>,
) -> Response {
    let slug = body.slug.trim().to_string();
    if slug.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "slug is required" })),
        )
            .into_response();
    }
    let mut cfg = state.config.write().await;
    cfg.routes.insert(
        slug.clone(),
        RouteConfig {
            path: PathBuf::from(body.path),
            sensitive_mode: body.sensitive_mode,
            read_only: body.read_only,
            description: body.description,
        },
    );
    if let Err(e) = cfg.save(&state.config_path) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response();
    }
    state.emit("routes_updated");
    Json(json!({ "ok": true, "slug": slug })).into_response()
}

async fn api_delete_route(
    State(state): State<Arc<AppState>>,
    Path(slug): Path<String>,
) -> Response {
    let mut cfg = state.config.write().await;
    let removed = cfg.routes.remove(&slug).is_some();
    let _ = cfg.save(&state.config_path);
    state.emit("routes_updated");
    Json(json!({ "removed": removed })).into_response()
}

async fn api_list_keys(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.auth.list_api_keys().await)
}

#[derive(Deserialize)]
struct CreateKeyBody {
    label: String,
    #[serde(default = "default_scope")]
    scope: String,
    #[serde(default = "default_ttl")]
    ttl: String,
}

fn default_scope() -> String {
    "*".to_string()
}

fn default_ttl() -> String {
    "never".to_string()
}

async fn api_create_key(
    State(state): State<Arc<AppState>>,
    Json(body): Json<CreateKeyBody>,
) -> Response {
    let ttl = match parse_ttl(&body.ttl) {
        Ok(t) => t,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };
    match state.auth.create_api_key(body.label, body.scope, ttl).await {
        Ok((raw_key, meta)) => (
            StatusCode::CREATED,
            Json(json!({ "key": raw_key, "meta": meta })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_revoke_key(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let removed = state.auth.revoke_api_key(&id).await.unwrap_or(false);
    Json(json!({ "revoked": removed }))
}

async fn api_oauth_clients(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.auth.list_oauth_clients().await)
}

async fn api_tunnel_status(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let cfg = state.config.read().await.clone();
    let secrets = state.auth.get_secrets().await;
    let status = state.tunnel_status.read().await.clone();
    Json(json!({
        "status": status,
        "mode": cfg.tunnel.mode,
        "public_url": cfg.tunnel.public_url,
        "ngrok_domain": cfg.tunnel.ngrok_domain,
        "has_cloudflare_token": secrets.cloudflare_tunnel_token.as_deref().is_some_and(|s| !s.is_empty()),
        "has_ngrok_token": secrets.ngrok_authtoken.as_deref().is_some_and(|s| !s.is_empty()),
    }))
}

#[derive(Deserialize)]
struct ConfigureTunnelBody {
    mode: TunnelMode,
    public_url: Option<String>,
    ngrok_domain: Option<String>,
    cloudflare_tunnel_token: Option<String>,
    ngrok_authtoken: Option<String>,
    #[serde(default)]
    restart: bool,
}

async fn api_tunnel_configure(
    State(state): State<Arc<AppState>>,
    Json(body): Json<ConfigureTunnelBody>,
) -> Response {
    {
        let mut cfg = state.config.write().await;
        cfg.tunnel.mode = body.mode;
        if let Some(u) = body.public_url {
            let trimmed = u.trim();
            cfg.tunnel.public_url = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            };
        }
        if let Some(d) = body.ngrok_domain {
            let trimmed = d.trim();
            cfg.tunnel.ngrok_domain = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            };
        }
        if let Err(e) = cfg.save(&state.config_path) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    }

    let mut secrets = state.auth.get_secrets().await;
    let mut dirty = false;
    if let Some(tok) = body.cloudflare_tunnel_token {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            if trimmed.len() < 40 || trimmed.contains(char::is_whitespace) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": "Invalid Cloudflare tunnel token (too short or contains spaces)." })),
                )
                    .into_response();
            }
            secrets.cloudflare_tunnel_token = Some(trimmed.to_string());
            dirty = true;
        }
    }
    if let Some(tok) = body.ngrok_authtoken {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            if trimmed.len() < 20 || trimmed.contains(char::is_whitespace) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": "Invalid ngrok authtoken (too short or contains spaces)." })),
                )
                    .into_response();
            }
            secrets.ngrok_authtoken = Some(trimmed.to_string());
            dirty = true;
        }
    }
    if dirty {
        if let Err(e) = state.auth.update_secrets(secrets).await {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    }

    if body.restart {
        state.restart_tunnel().await;
    } else {
        state.emit("tunnel_configured");
    }

    Json(json!({ "ok": true, "mode": body.mode })).into_response()
}

async fn api_check_deps() -> impl IntoResponse {
    Json(json!([
        check_dependency("cloudflared"),
        check_dependency("ngrok"),
    ]))
}

#[derive(Deserialize)]
struct InstallDepBody {
    name: String,
}

async fn api_install_dep(Json(body): Json<InstallDepBody>) -> Response {
    match install_dependency(&body.name).await {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_update_check() -> Response {
    match crate::updater::check_for_update().await {
        Ok(res) => Json(res).into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_update_download(State(state): State<Arc<AppState>>) -> Response {
    let check = match crate::updater::check_for_update().await {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "ok": false, "error": e.to_string() })),
            )
                .into_response();
        }
    };
    let Some(asset) = check.asset else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": format!("no asset for {}", check.platform_key) })),
        )
            .into_response();
    };
    let data_dir = state.config.read().await.data_dir.clone();
    let filename = asset
        .url
        .rsplit('/')
        .next()
        .unwrap_or("dcp-update.bin");
    let dest = data_dir.join("updates").join(filename);
    match crate::updater::download_and_verify(&asset, &dest).await {
        Ok(sha256) => {
            #[cfg(windows)]
            let launched = {
                use std::os::windows::process::CommandExt;
                let ext = dest.extension().and_then(|s| s.to_str()).unwrap_or("");
                if ext == "zip" {
                    let app_dir = std::env::current_exe()
                        .ok()
                        .and_then(|p| p.parent().map(|d| d.display().to_string()))
                        .unwrap_or_else(|| ".".to_string());
                    let ps_path = std::env::temp_dir().join("dcp-update.ps1");
                    let script = format!(
                        "Start-Sleep -Milliseconds 1000\n\
                         taskkill /F /IM dcp-web.exe /IM dcp.exe /IM cloudflared.exe /IM ngrok.exe 2>$null | Out-Null\n\
                         Start-Sleep -Milliseconds 600\n\
                         Expand-Archive -Path '{}' -DestinationPath '{}' -Force\n\
                         Remove-Item -Path '{}' -Force -ErrorAction SilentlyContinue\n\
                         Start-Process -FilePath (Join-Path '{}' 'dcp-web.exe')\n",
                        dest.display().to_string().replace('\'', "''"),
                        app_dir.replace('\'', "''"),
                        dest.display().to_string().replace('\'', "''"),
                        app_dir.replace('\'', "''"),
                    );
                    let _ = std::fs::write(&ps_path, script);
                    let ps_file = ps_path.display().to_string();
                    let needs_admin = app_dir.to_lowercase().contains("program files");
                    let ok = if needs_admin {
                        let elevate_cmd = format!(
                            "Start-Process powershell -Verb RunAs -WindowStyle Hidden -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','{}'",
                            ps_file.replace('\'', "''")
                        );
                        std::process::Command::new("powershell")
                            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &elevate_cmd])
                            .creation_flags(0x0000_0008 | 0x0800_0000)
                            .spawn()
                            .is_ok()
                    } else {
                        std::process::Command::new("powershell")
                            .args([
                                "-NoProfile",
                                "-ExecutionPolicy",
                                "Bypass",
                                "-WindowStyle",
                                "Hidden",
                                "-File",
                                &ps_file,
                            ])
                            .creation_flags(0x0000_0008 | 0x0800_0000)
                            .spawn()
                            .is_ok()
                    };
                    if ok {
                        tokio::spawn(async {
                            tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                            std::process::exit(0);
                        });
                    }
                    ok
                } else if ext == "exe" {
                    std::process::Command::new(&dest)
                        .args(["/SILENT", "/CLOSEAPPLICATIONS", "/RESTARTAPPLICATIONS"])
                        .creation_flags(0x0000_0008) // DETACHED_PROCESS
                        .spawn()
                        .is_ok()
                } else {
                    false
                }
            };
            #[cfg(not(windows))]
            let launched = false;

            Json(json!({
                "ok": true,
                "path": dest,
                "sha256": sha256,
                "version": check.latest_version,
                "launched": launched,
            }))
            .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_stop_tunnel(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    state.stop_tunnel().await;
    Json(json!({ "ok": true }))
}

async fn api_restart_tunnel(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    state.restart_tunnel().await;
    Json(json!({ "ok": true }))
}

async fn api_app_uninstall() -> Response {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let unins = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("unins000.exe")));
        if let Some(path) = unins.filter(|p| p.exists()) {
            let launched = std::process::Command::new(&path)
                .creation_flags(0x0000_0008) // DETACHED_PROCESS
                .spawn()
                .is_ok();
            return Json(json!({ "ok": launched, "launched": launched })).into_response();
        }
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "unins000.exe not found (portable install?)" })),
        )
            .into_response();
    }
    #[cfg(target_os = "linux")]
    {
        let script = "systemctl disable --now dcp 2>/dev/null || true; rm -f /etc/systemd/system/dcp.service /usr/local/bin/dcp /usr/local/bin/dcp.sh; rm -rf \"$HOME/.local/share/dcp\" \"$HOME/.local/share/applications/dcp.desktop\" \"$HOME/.config/autostart/dcp-web.desktop\"";
        let launched = std::process::Command::new("pkexec")
            .args(["sh", "-c", script])
            .spawn()
            .is_ok();
        if launched {
            return Json(json!({ "ok": true, "launched": true })).into_response();
        }
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Run `dcp.sh uninstall` (or `sudo rm -f /usr/local/bin/dcp`) in terminal." })),
        )
            .into_response();
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({ "ok": false, "error": "Use your OS package/install script to uninstall." })),
        )
            .into_response()
    }
}

async fn api_audit(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.audit.recent(100).await)
}

#[derive(Deserialize)]
struct AuditClearBody {
    mode: String,
}

async fn api_audit_clear(
    State(state): State<Arc<AppState>>,
    Json(body): Json<AuditClearBody>,
) -> Response {
    let res = match body.mode.as_str() {
        "7d" => state.audit.clear_last_days(7).await,
        "all" => state.audit.clear_all().await,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": "mode must be '7d' or 'all'" })),
            )
                .into_response()
        }
    };
    match res {
        Ok(removed) => {
            state.emit("audit_cleared");
            Json(json!({ "ok": true, "removed": removed })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

fn apply_windows_autostart(name: &str, exe_name: &str, args: &str, enable: bool) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        if enable {
            let exe = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.join(exe_name)))
                .unwrap_or_else(|| std::path::PathBuf::from(exe_name));
            let val = if args.is_empty() {
                format!("\"{}\"", exe.display())
            } else {
                format!("\"{}\" {args}", exe.display())
            };
            let _ = std::process::Command::new("reg")
                .args([
                    "add",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    "/v",
                    name,
                    "/t",
                    "REG_SZ",
                    "/d",
                    &val,
                    "/f",
                ])
                .creation_flags(0x0800_0000)
                .status();
        } else {
            let _ = std::process::Command::new("reg")
                .args([
                    "delete",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    "/v",
                    name,
                    "/f",
                ])
                .creation_flags(0x0800_0000)
                .status();
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (name, exe_name, args, enable);
    }
}

async fn api_backup_export(State(state): State<Arc<AppState>>) -> Response {
    use base64::Engine;
    let data_dir = state.config.read().await.data_dir.clone();
    let config_raw = tokio::fs::read_to_string(&state.config_path)
        .await
        .unwrap_or_default();
    let vault_path = data_dir.join("vault.enc");
    let vault_b64 = tokio::fs::read(&vault_path)
        .await
        .ok()
        .map(|b| base64::engine::general_purpose::STANDARD.encode(b));

    Json(json!({
        "format": "dcp-backup-v1",
        "exported_at": Utc::now().to_rfc3339(),
        "config_toml": config_raw,
        "vault_enc_b64": vault_b64,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct BackupRestoreBody {
    config_toml: Option<String>,
    vault_enc_b64: Option<String>,
}

async fn api_backup_restore(
    State(state): State<Arc<AppState>>,
    Json(body): Json<BackupRestoreBody>,
) -> Response {
    use base64::Engine;
    let data_dir = state.config.read().await.data_dir.clone();
    if let Some(cfg_str) = body.config_toml {
        if let Err(e) = tokio::fs::write(&state.config_path, cfg_str).await {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": e.to_string() })),
            )
                .into_response();
        }
    }
    if let Some(b64) = body.vault_enc_b64 {
        match base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
            Ok(bytes) => {
                let _ = tokio::fs::create_dir_all(&data_dir).await;
                if let Err(e) = tokio::fs::write(data_dir.join("vault.enc"), bytes).await {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({ "ok": false, "error": e.to_string() })),
                    )
                        .into_response();
                }
            }
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": format!("invalid base64: {e}") })),
                )
                    .into_response();
            }
        }
    }
    state.emit("backup_restored");
    Json(json!({ "ok": true, "message": "Backup restored. Restart DCP to apply." })).into_response()
}

async fn api_events(
    State(state): State<Arc<AppState>>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = state.events.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|res| {
        res.ok()
            .map(|msg| Ok(Event::default().data(msg)))
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}
