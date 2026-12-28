use crate::state::{AppState, SessionInfo};
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Form, Json, Router,
};
use chrono::{Duration, Utc};
use dcp_auth::AuthCode;
use dcp_core::{AccessScope, AuditEntry};
use dcp_tools::{call_tool, list_tools, ToolContext};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use tower_http::cors::{Any, CorsLayer};
use uuid::Uuid;

pub fn build_mcp_router(state: Arc<AppState>, expose_ui: bool) -> Router {
    let mut router = Router::new()
        .route("/health", get(health))
        .route("/dcp", post(mcp_root_post).get(mcp_get).delete(mcp_delete))
        .route(
            "/dcp/d/{slug}",
            post(mcp_route_post).get(mcp_get).delete(mcp_delete),
        )
        .route(
            "/dcp/p/{profile}",
            post(mcp_profile_post).get(mcp_get).delete(mcp_delete),
        )
        .route("/dcp/coding", post(mcp_shorthand_coding).get(mcp_get).delete(mcp_delete))
        .route("/dcp/ops", post(mcp_shorthand_ops).get(mcp_get).delete(mcp_delete))
        .route("/dcp/db", post(mcp_shorthand_db).get(mcp_get).delete(mcp_delete))
        .route("/dcp/desktop", post(mcp_shorthand_desktop).get(mcp_get).delete(mcp_delete))
        .route("/dcp/full", post(mcp_shorthand_full).get(mcp_get).delete(mcp_delete))
        // Backwards-compatible aliases
        .route("/mcp", post(mcp_root_post).get(mcp_get).delete(mcp_delete))
        .route(
            "/mcp/d/{slug}",
            post(mcp_route_post).get(mcp_get).delete(mcp_delete),
        )
        .route(
            "/mcp/p/{profile}",
            post(mcp_profile_post).get(mcp_get).delete(mcp_delete),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(oauth_protected_root),
        )
        .route(
            "/.well-known/oauth-protected-resource/dcp",
            get(oauth_protected_root),
        )
        .route(
            "/.well-known/oauth-protected-resource/dcp/d/{slug}",
            get(oauth_protected_slug),
        )
        .route(
            "/.well-known/oauth-protected-resource/dcp/p/{profile}",
            get(oauth_protected_profile),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(oauth_protected_root),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp/d/{slug}",
            get(oauth_protected_slug),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp/p/{profile}",
            get(oauth_protected_profile),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(oauth_as_metadata),
        )
        .route("/oauth/register", post(oauth_register))
        .route(
            "/oauth/authorize",
            get(oauth_authorize_get).post(oauth_authorize_post),
        )
        .route("/oauth/token", post(oauth_token))
        .route("/auth/google/login", get(google_login_stub))
        .route("/auth/discord/login", get(discord_login_stub))
        .route("/auth/password/login", post(password_login))
        .with_state(Arc::clone(&state))
        .layer(
            CorsLayer::new()
                .allow_origin(Any)
                .allow_methods(Any)
                .allow_headers(Any)
                .expose_headers([
                    axum::http::header::HeaderName::from_static("mcp-session-id"),
                ]),
        );

    if expose_ui {
        router = router.nest("/ui", crate::admin_http::build_ui_only_router());
    }

    router
}

async fn health(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let tunnel = state.tunnel_status.read().await.clone();
    Json(json!({
        "ok": true,
        "service": "dcp",
        "tunnel_connected": tunnel.connected,
        "mode": tunnel.mode,
    }))
}

async fn mcp_root_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(body): Json<Value>,
) -> Response {
    let cfg = state.config.read().await.clone();
    let ctx = ToolContext {
        scope: AccessScope::Global {
            home: cfg.default_root.clone(),
            allow_all_partitions: cfg.allow_all_partitions,
        },
        sensitive_mode: cfg.sensitive_mode,
        read_only: false,
        profile: cfg.default_profile.clone(),
        allowed_tools: Vec::new(),
        blocked_tools: cfg.blocked_tools.clone(),
        data_dir: cfg.data_dir.clone(),
    };
    handle_mcp_rpc(state, headers, query, body, "global", None, ctx).await
}

async fn mcp_route_post(
    State(state): State<Arc<AppState>>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(body): Json<Value>,
) -> Response {
    let cfg = state.config.read().await.clone();
    let Some(route) = cfg.routes.get(&slug).cloned() else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("unknown route '/mcp/d/{slug}'") })),
        )
            .into_response();
    };
    let ctx = ToolContext {
        scope: AccessScope::Jailed {
            slug: slug.clone(),
            root: route.path,
        },
        sensitive_mode: route.sensitive_mode.unwrap_or(cfg.sensitive_mode),
        read_only: route.read_only,
        profile: cfg.default_profile.clone(),
        allowed_tools: Vec::new(),
        blocked_tools: cfg.blocked_tools.clone(),
        data_dir: cfg.data_dir.clone(),
    };
    let scope_req = format!("d/{slug}");
    handle_mcp_rpc(state, headers, query, body, &scope_req, Some(scope_req.as_str()), ctx).await
}

async fn mcp_profile_post(
    State(state): State<Arc<AppState>>,
    Path(profile_name): Path<String>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(body): Json<Value>,
) -> Response {
    let cfg = state.config.read().await.clone();
    let is_builtin = matches!(
        profile_name.as_str(),
        "coding" | "ops" | "db" | "desktop" | "full"
    );
    let profile = cfg.profiles.get(&profile_name).cloned();
    if profile.is_none() && !is_builtin {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("unknown profile '/dcp/p/{profile_name}'") })),
        )
            .into_response();
    }
    let profile = profile.unwrap_or_default();
    let mut blocked = cfg.blocked_tools.clone();
    blocked.extend(profile.blocked_tools);
    let scope = if let Some(root) = profile.root {
        AccessScope::Jailed {
            slug: format!("p-{profile_name}"),
            root,
        }
    } else {
        AccessScope::Global {
            home: cfg.default_root.clone(),
            allow_all_partitions: cfg.allow_all_partitions,
        }
    };
    let ctx = ToolContext {
        scope,
        sensitive_mode: profile.sensitive_mode.unwrap_or(cfg.sensitive_mode),
        read_only: profile.read_only,
        profile: if is_builtin {
            profile_name.clone()
        } else {
            cfg.default_profile.clone()
        },
        allowed_tools: profile.allowed_tools,
        blocked_tools: blocked,
        data_dir: cfg.data_dir.clone(),
    };
    let scope_req = format!("p/{profile_name}");
    handle_mcp_rpc(state, headers, query, body, &scope_req, Some(scope_req.as_str()), ctx).await
}

async fn mcp_shorthand_coding(
    state: State<Arc<AppState>>, headers: HeaderMap, query: Query<HashMap<String, String>>, body: Json<Value>,
) -> Response {
    mcp_profile_post(state, Path("coding".to_string()), headers, query, body).await
}
async fn mcp_shorthand_ops(
    state: State<Arc<AppState>>, headers: HeaderMap, query: Query<HashMap<String, String>>, body: Json<Value>,
) -> Response {
    mcp_profile_post(state, Path("ops".to_string()), headers, query, body).await
}
async fn mcp_shorthand_db(
    state: State<Arc<AppState>>, headers: HeaderMap, query: Query<HashMap<String, String>>, body: Json<Value>,
) -> Response {
    mcp_profile_post(state, Path("db".to_string()), headers, query, body).await
}
async fn mcp_shorthand_desktop(
    state: State<Arc<AppState>>, headers: HeaderMap, query: Query<HashMap<String, String>>, body: Json<Value>,
) -> Response {
    mcp_profile_post(state, Path("desktop".to_string()), headers, query, body).await
}
async fn mcp_shorthand_full(
    state: State<Arc<AppState>>, headers: HeaderMap, query: Query<HashMap<String, String>>, body: Json<Value>,
) -> Response {
    mcp_profile_post(state, Path("full".to_string()), headers, query, body).await
}

#[allow(clippy::too_many_arguments)]
async fn handle_mcp_rpc(
    state: Arc<AppState>,
    headers: HeaderMap,
    query: HashMap<String, String>,
    body: Value,
    route_label: &str,
    required_scope: Option<&str>,
    ctx: ToolContext,
) -> Response {
    let require_auth = state.config.read().await.auth.require_auth;
    let actor = if require_auth {
        let Some(token) = extract_token(&headers, &query) else {
            return unauthorized(&headers, route_label);
        };
        match state.auth.validate_token(&token, required_scope).await {
            Some(who) => who,
            None => return unauthorized(&headers, route_label),
        }
    } else {
        "no-auth".to_string()
    };

    let id = body.get("id").cloned().unwrap_or(Value::Null);
    let method = body.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = body.get("params").cloned().unwrap_or_else(|| json!({}));

    let mut session_id_out: Option<String> = None;

    let response_body = match method {
        "initialize" => {
            let sid = Uuid::new_v4().to_string();
            let raw_name = params
                .pointer("/clientInfo/name")
                .and_then(|v| v.as_str());
            let ua = headers
                .get(axum::http::header::USER_AGENT)
                .and_then(|v| v.to_str().ok());
            let client_name = Some(resolve_client_label(raw_name, &actor, ua, &state).await);
            state.sessions.write().await.insert(
                sid.clone(),
                SessionInfo {
                    scope_key: route_label.to_string(),
                    client_name,
                    actor: actor.clone(),
                    created_at: Utc::now(),
                },
            );
            session_id_out = Some(sid);
            state.emit(format!("mcp_init:{route_label}"));
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": { "name": "DCP", "version": env!("CARGO_PKG_VERSION") },
                    "instructions": format!(
                        "Device Control Protocol (DCP) powered by MCP. Route: {route_label}. Mode: {:?}.",
                        ctx.sensitive_mode
                    ),
                }
            })
        }
        "notifications/initialized" => {
            return StatusCode::ACCEPTED.into_response();
        }
        "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "tools": list_tools(&ctx) }
        }),
        "tools/call" => {
            let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let tool_args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let raw_args = serde_json::to_string_pretty(&tool_args).unwrap_or_default();
            let (bounded_args, _) = dcp_core::truncate_utf8(&raw_args, 2048);
            let args_preview = if ctx.sensitive_mode == dcp_core::SensitiveMode::Strict {
                dcp_core::redact_secrets(&bounded_args)
            } else {
                bounded_args
            };

            let started = std::time::Instant::now();
            match call_tool(&ctx, tool_name, &tool_args).await {
                Ok(res) => {
                    let duration_ms = started.elapsed().as_millis() as u64;
                    let raw_out = res
                        .pointer("/content/0/text")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let (bounded_out, _) = dcp_core::truncate_utf8(&raw_out, 2048);
                    let output_preview = if ctx.sensitive_mode == dcp_core::SensitiveMode::Strict {
                        dcp_core::redact_secrets(&bounded_out)
                    } else {
                        bounded_out
                    };
                    state
                        .audit
                        .append(AuditEntry {
                            ts: Utc::now(),
                            event: "tool_call".into(),
                            tool: Some(tool_name.into()),
                            route: Some(route_label.into()),
                            actor: Some(actor),
                            ok: true,
                            detail: None,
                            duration_ms: Some(duration_ms),
                            args: Some(args_preview),
                            output: Some(output_preview),
                        })
                        .await;
                    state.emit(format!("tool:{tool_name}"));
                    json!({ "jsonrpc": "2.0", "id": id, "result": res })
                }
                Err(err) => {
                    let duration_ms = started.elapsed().as_millis() as u64;
                    state
                        .audit
                        .append(AuditEntry {
                            ts: Utc::now(),
                            event: "tool_call".into(),
                            tool: Some(tool_name.into()),
                            route: Some(route_label.into()),
                            actor: Some(actor),
                            ok: false,
                            detail: Some(err.to_string()),
                            duration_ms: Some(duration_ms),
                            args: Some(args_preview),
                            output: None,
                        })
                        .await;
                    state.emit(format!("tool:{tool_name}"));
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "isError": true,
                            "content": [{ "type": "text", "text": err.to_string() }]
                        }
                    })
                }
            }
        }
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("method not found: {method}") }
        }),
    };

    let mut resp = Json(response_body).into_response();
    if let Some(sid) = session_id_out {
        if let Ok(val) = HeaderValue::from_str(&sid) {
            resp.headers_mut().insert("mcp-session-id", val);
        }
    }
    resp
}

async fn mcp_get() -> Response {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        Json(json!({ "error": "SSE stream not opened on stateless GET; use POST for MCP JSON-RPC" })),
    )
        .into_response()
}

async fn mcp_delete(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Some(sid) = headers.get("mcp-session-id").and_then(|v| v.to_str().ok()) {
        state.sessions.write().await.remove(sid);
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn oauth_protected_root(headers: HeaderMap) -> impl IntoResponse {
    let origin = request_origin(&headers);
    Json(json!({
        "resource": format!("{origin}/dcp"),
        "authorization_servers": [origin],
        "bearer_methods_supported": ["header", "query"],
        "scopes_supported": ["mcp:tools"],
    }))
}

async fn oauth_protected_slug(headers: HeaderMap, Path(slug): Path<String>) -> impl IntoResponse {
    let origin = request_origin(&headers);
    Json(json!({
        "resource": format!("{origin}/dcp/d/{slug}"),
        "authorization_servers": [origin],
        "bearer_methods_supported": ["header", "query"],
        "scopes_supported": [format!("d/{slug}"), "mcp:tools"],
    }))
}

async fn oauth_protected_profile(
    headers: HeaderMap,
    Path(profile): Path<String>,
) -> impl IntoResponse {
    let origin = request_origin(&headers);
    Json(json!({
        "resource": format!("{origin}/dcp/p/{profile}"),
        "authorization_servers": [origin],
        "bearer_methods_supported": ["header", "query"],
        "scopes_supported": [format!("p/{profile}"), "mcp:tools"],
    }))
}

async fn oauth_as_metadata(headers: HeaderMap) -> impl IntoResponse {
    let origin = request_origin(&headers);
    Json(json!({
        "issuer": origin,
        "authorization_endpoint": format!("{origin}/oauth/authorize"),
        "token_endpoint": format!("{origin}/oauth/token"),
        "registration_endpoint": format!("{origin}/oauth/register"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
        "scopes_supported": ["mcp:tools"],
    }))
}

async fn oauth_register(
    State(state): State<Arc<AppState>>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    let redirect_uris: Vec<String> = body
        .get("redirect_uris")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let client_name = body
        .get("client_name")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let auth_method = body
        .get("token_endpoint_auth_method")
        .and_then(|v| v.as_str())
        .unwrap_or("client_secret_post");
    let with_secret = auth_method != "none";

    match state
        .auth
        .register_oauth_client(client_name, redirect_uris, with_secret)
        .await
    {
        Ok(client) => {
            let mut resp = json!({
                "client_id": client.client_id,
                "client_name": client.client_name,
                "redirect_uris": client.redirect_uris,
                "token_endpoint_auth_method": auth_method,
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
            });
            if let Some(secret) = client.client_secret {
                resp["client_secret"] = Value::String(secret);
            }
            (StatusCode::CREATED, Json(resp)).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn oauth_authorize_get(Query(q): Query<HashMap<String, String>>) -> Html<String> {
    let client_id = q.get("client_id").cloned().unwrap_or_default();
    let redirect_uri = q.get("redirect_uri").cloned().unwrap_or_default();
    let state = q.get("state").cloned().unwrap_or_default();
    let code_challenge = q.get("code_challenge").cloned().unwrap_or_default();
    let code_challenge_method = q
        .get("code_challenge_method")
        .cloned()
        .unwrap_or_else(|| "S256".into());
    let scope = q
        .get("scope")
        .cloned()
        .unwrap_or_else(|| "mcp:tools".into());
    Html(render_authorize_html(
        &client_id,
        &redirect_uri,
        &state,
        &code_challenge,
        &code_challenge_method,
        &scope,
        None,
    ))
}

#[derive(Deserialize)]
struct AuthorizeForm {
    client_id: String,
    redirect_uri: String,
    state: String,
    code_challenge: String,
    code_challenge_method: String,
    scope: String,
    token: Option<String>,
    username: Option<String>,
    password: Option<String>,
}

async fn oauth_authorize_post(
    State(state): State<Arc<AppState>>,
    Form(form): Form<AuthorizeForm>,
) -> Response {
    if !form.client_id.trim().is_empty()
        && !state
            .auth
            .is_redirect_uri_allowed(&form.client_id, &form.redirect_uri)
            .await
    {
        return (
            StatusCode::BAD_REQUEST,
            Html(render_authorize_html(
                &form.client_id,
                &form.redirect_uri,
                &form.state,
                &form.code_challenge,
                &form.code_challenge_method,
                &form.scope,
                Some("Unregistered or mismatched redirect_uri for this client."),
            )),
        )
            .into_response();
    }

    let authorized = if let Some(tok) = form.token.as_deref().filter(|s| !s.trim().is_empty()) {
        state.auth.validate_token(tok, None).await.is_some()
    } else if let (Some(u), Some(p)) = (form.username.as_deref(), form.password.as_deref()) {
        state.auth.verify_local_password(u, p).await
    } else {
        !state.config.read().await.auth.require_auth
    };

    if !authorized {
        return (
            StatusCode::FORBIDDEN,
            Html(render_authorize_html(
                &form.client_id,
                &form.redirect_uri,
                &form.state,
                &form.code_challenge,
                &form.code_challenge_method,
                &form.scope,
                Some("Invalid API key or username/password."),
            )),
        )
            .into_response();
    }

    let code = AuthCode {
        client_id: form.client_id,
        redirect_uri: form.redirect_uri.clone(),
        code_challenge: if form.code_challenge.is_empty() {
            None
        } else {
            Some(form.code_challenge)
        },
        code_challenge_method: Some(form.code_challenge_method),
        scope: form.scope,
        resource: None,
        expires_at: Utc::now() + Duration::minutes(5),
    };

    match state.auth.issue_auth_code(code).await {
        Ok(raw_code) => {
            let sep = if form.redirect_uri.contains('?') { "&" } else { "?" };
            let mut target = format!("{}{sep}code={raw_code}", form.redirect_uri);
            if !form.state.is_empty() {
                target.push_str(&format!("&state={}", form.state));
            }
            Redirect::to(&target).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn oauth_token(
    State(state): State<Arc<AppState>>,
    Form(params): Form<HashMap<String, String>>,
) -> Response {
    let grant = params.get("grant_type").map(|s| s.as_str()).unwrap_or("");
    let res = match grant {
        "authorization_code" => {
            let code = params.get("code").map(|s| s.as_str()).unwrap_or("");
            let verifier = params.get("code_verifier").map(|s| s.as_str());
            state.auth.exchange_auth_code(code, verifier).await
        }
        "refresh_token" => {
            let rt = params.get("refresh_token").map(|s| s.as_str()).unwrap_or("");
            state.auth.exchange_refresh_token(rt).await
        }
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "unsupported_grant_type" })),
            )
                .into_response();
        }
    };

    match res {
        Ok((access_token, refresh_token, scope)) => Json(json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": 86400,
            "refresh_token": refresh_token,
            "scope": scope,
        }))
        .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid_grant", "error_description": e.to_string() })),
        )
            .into_response(),
    }
}

async fn google_login_stub() -> Response {
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(json!({ "message": "Google OAuth login ready to wire: configure google_client_id & google_client_secret in encrypted vault." })),
    )
        .into_response()
}

async fn discord_login_stub() -> Response {
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(json!({ "message": "Discord OAuth login ready to wire: configure discord_client_id & discord_client_secret in encrypted vault." })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct PasswordLoginBody {
    username: String,
    password: String,
}

async fn password_login(
    State(state): State<Arc<AppState>>,
    Json(body): Json<PasswordLoginBody>,
) -> Response {
    if state.auth.verify_local_password(&body.username, &body.password).await {
        Json(json!({ "ok": true, "username": body.username })).into_response()
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": "invalid credentials" })),
        )
            .into_response()
    }
}

fn extract_token(headers: &HeaderMap, query: &HashMap<String, String>) -> Option<String> {
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        if let Some(stripped) = auth.strip_prefix("Bearer ") {
            return Some(stripped.trim().to_string());
        }
    }
    for key in ["x-dcp-token", "x-localbridge-token"] {
        if let Some(v) = headers.get(key).and_then(|v| v.to_str().ok()) {
            let t = v.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    for key in ["access_token", "token", "api_key"] {
        if let Some(v) = query.get(key) {
            let t = v.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    None
}

fn request_origin(headers: &HeaderMap) -> String {
    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .unwrap_or("http");
    let host = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get("host"))
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .unwrap_or("127.0.0.1:55555");
    format!("{proto}://{host}")
}

fn label_from_hint(s: &str) -> Option<&'static str> {
    let lower = s.to_lowercase();
    if lower.contains("googleusercontent.com") || lower.contains("gemini") || lower.contains("google") {
        Some("Gemini")
    } else if lower.contains("chatgpt.com") || lower.contains("openai") {
        Some("ChatGPT")
    } else if lower.contains("claude.ai") || lower.contains("anthropic") || lower.contains("claude") {
        Some("Claude")
    } else if lower.contains("cursor") {
        Some("Cursor")
    } else if lower.contains("windsurf") {
        Some("Windsurf")
    } else {
        None
    }
}

async fn resolve_client_label(
    raw_name: Option<&str>,
    actor: &str,
    user_agent: Option<&str>,
    state: &Arc<AppState>,
) -> String {
    if let Some(cid) = actor.strip_prefix("oauth:") {
        let clients = state.auth.list_oauth_clients().await;
        if let Some(c) = clients.iter().find(|c| c.client_id == cid) {
            for uri in &c.redirect_uris {
                if let Some(lbl) = label_from_hint(uri) {
                    return lbl.to_string();
                }
            }
            if let Some(name) = c.client_name.as_deref() {
                if let Some(lbl) = label_from_hint(name) {
                    return lbl.to_string();
                }
            }
        }
    }
    if let Some(n) = raw_name {
        if let Some(lbl) = label_from_hint(n) {
            return lbl.to_string();
        }
    }
    if let Some(ua) = user_agent {
        if let Some(lbl) = label_from_hint(ua) {
            return lbl.to_string();
        }
    }
    match raw_name.map(str::trim).filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("mcp")) {
        Some(n) => n.to_string(),
        None => "MCP Client".to_string(),
    }
}

fn unauthorized(headers: &HeaderMap, route_label: &str) -> Response {
    let origin = request_origin(headers);
    let meta = if route_label == "global" {
        format!("{origin}/.well-known/oauth-protected-resource/dcp")
    } else {
        format!("{origin}/.well-known/oauth-protected-resource/dcp/{route_label}")
    };
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "AUTHENTICATION_FAILED", "message": "Authentication required." })),
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(&format!("Bearer resource_metadata=\"{meta}\"")) {
        resp.headers_mut().insert("www-authenticate", val);
    }
    resp
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            other => out.push(other),
        }
    }
    out
}

fn render_authorize_html(
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    code_challenge: &str,
    code_challenge_method: &str,
    scope: &str,
    error: Option<&str>,
) -> String {
    let client_id = html_escape(client_id);
    let redirect_uri = html_escape(redirect_uri);
    let state = html_escape(state);
    let code_challenge = html_escape(code_challenge);
    let code_challenge_method = html_escape(code_challenge_method);
    let scope = html_escape(scope);
    let err_html = error
        .map(|e| format!(r#"<p style="color:#f48771;margin:0 0 12px">{}</p>"#, html_escape(e)))
        .unwrap_or_default();
    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Authorize DCP</title>
<style>body{{font-family:system-ui,sans-serif;background:#191919;color:#ececec;display:grid;place-items:center;min-height:100vh;margin:0}}
form{{background:#1f1f1f;border:1px solid #2f2f2f;padding:24px;border-radius:12px;width:min(380px,92vw)}}
input,button{{width:100%;box-sizing:border-box;padding:10px;border-radius:6px;margin:6px 0 12px;border:1px solid #3a3a3a;background:#141414;color:#fff}}
button{{background:#0078d4;border:0;font-weight:600;cursor:pointer}}small{{color:#9e9e9e}}</style></head>
<body><form method="post" action="/oauth/authorize">
<h2 style="margin:0 0 6px">DCP — Authorize MCP Client</h2>
<small>Device Control Protocol • Scope: {scope}</small>{err_html}
<input type="hidden" name="client_id" value="{client_id}">
<input type="hidden" name="redirect_uri" value="{redirect_uri}">
<input type="hidden" name="state" value="{state}">
<input type="hidden" name="code_challenge" value="{code_challenge}">
<input type="hidden" name="code_challenge_method" value="{code_challenge_method}">
<input type="hidden" name="scope" value="{scope}">
<label>API Key</label><input type="password" name="token" placeholder="dcp-...">
<button type="submit">Authorize</button>
<small>Enter a scoped or global dcp- API key to grant access.</small>
</form></body></html>"#
    )
}
