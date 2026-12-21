//! REST API and embedded Web UI for hajimi-paw.

use crate::db::{SecretMeta, Store};
use crate::nodes::{NodeManager, NodePatch};
use crate::vault::warden::{self, WardenConfigInput};
use crate::vault::{SecretKind, Vault};
use aes_gcm::aead::rand_core::RngCore;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use mcp_server_core::axum::body::Body;
use mcp_server_core::axum::extract::{Path, Query, Request, State};
use mcp_server_core::axum::http::{HeaderMap, StatusCode, Uri, header};
use mcp_server_core::axum::middleware::{self, Next};
use mcp_server_core::axum::response::{IntoResponse, Response};
use mcp_server_core::axum::routing::{get, post};
use mcp_server_core::axum::{Json, Router};
use rust_embed::RustEmbed;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use url::form_urlencoded;

const SESSION_COOKIE: &str = "hp_session";
const SESSION_TTL_SECS: u64 = 30 * 24 * 3600;

#[derive(RustEmbed)]
#[folder = "web/dist/"]
struct Assets;

#[derive(Clone)]
pub struct WebState {
    pub nodes: NodeManager,
    pub vault: Arc<Vault>,
    pub store: Arc<Store>,
    pub public_url: String,
    pub version: String,
    pub session_key: Arc<[u8; 32]>,
    pub password_hash: [u8; 32],
}

impl WebState {
    pub fn new(
        nodes: NodeManager,
        vault: Arc<Vault>,
        store: Arc<Store>,
        public_url: String,
        version: String,
        password: &str,
        session_secret: &[u8],
    ) -> Self {
        let key: [u8; 32] = Sha256::digest(session_secret).into();
        let password_hash: [u8; 32] = Sha256::digest(password.as_bytes()).into();
        Self {
            nodes,
            vault,
            store,
            public_url: public_url.trim_end_matches('/').to_string(),
            version,
            session_key: Arc::new(key),
            password_hash,
        }
    }
}

#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }
    fn unauthorized(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            message: message.into(),
        }
    }
    fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: message.into(),
        }
    }
    fn internal(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: message.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({"ok": false, "error": self.message})),
        )
            .into_response()
    }
}

type ApiResult = Result<Json<Value>, ApiError>;

pub fn router(state: WebState) -> Router {
    let protected = Router::new()
        .route("/api/nodes", get(list_nodes).post(create_node))
        .route(
            "/api/nodes/{target}",
            get(get_node).patch(patch_node).put(patch_node).delete(delete_node),
        )
        .route("/api/nodes/{target}/test", post(test_node))
        .route("/api/nodes/{target}/action", post(node_action))
        .route("/api/vault", get(list_vault).post(create_secret))
        .route("/api/vault/warden", get(get_warden_config))
        .route("/api/vault/warden/config", post(save_warden_config))
        .route("/api/vault/warden/sync", post(sync_warden))
        .route("/api/vault/{id}", get(get_secret).put(update_secret).delete(delete_secret))
        .route("/api/audit", get(query_audit))
        .route("/api/jobs", get(list_jobs))
        .route("/api/jobs/{id}/kill", post(kill_job))
        .route("/api/settings", get(settings))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_auth));

    let public = Router::new()
        .route("/api/auth/login", post(login))
        .route("/api/auth/logout", post(logout))
        .route("/api/auth/me", get(auth_me))
        .route("/api/health", get(api_health));

    let api = public
        .merge(protected)
        .route_layer(middleware::from_fn(no_store));

    Router::new()
        .merge(api)
        .route("/assets/{*path}", get(asset))
        .route("/", get(index))
        .fallback(spa_fallback)
        .with_state(state)
}

// ---------- Auth ----------

#[derive(Deserialize)]
struct LoginBody {
    password: String,
}

async fn login(
    State(st): State<WebState>,
    headers: HeaderMap,
    Json(body): Json<LoginBody>,
) -> Result<Response, ApiError> {
    let candidate: [u8; 32] = Sha256::digest(body.password.as_bytes()).into();
    if !bool::from(candidate.ct_eq(&st.password_hash)) {
        return Err(ApiError::unauthorized("invalid password"));
    }
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
        + SESSION_TTL_SECS;
    let token = sign_session(&st.session_key, exp);
    let cookie = session_cookie(&token, SESSION_TTL_SECS, exp, is_https(&st, &headers));
    let mut resp = Json(json!({"ok": true, "subject": "admin", "expires_at": exp})).into_response();
    if let Ok(v) = header::HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    Ok(resp)
}

async fn logout(State(st): State<WebState>, headers: HeaderMap) -> Response {
    let cookie = session_cookie("", 0, 0, is_https(&st, &headers));
    let mut resp = Json(json!({"ok": true})).into_response();
    if let Ok(v) = header::HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    resp
}

fn is_https(st: &WebState, headers: &HeaderMap) -> bool {
    if st.public_url.starts_with("https://") {
        return true;
    }
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(|v| v.trim().eq_ignore_ascii_case("https"))
        .unwrap_or(false)
}

fn cookie_expires(unix: u64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp(unix as i64, 0)
        .unwrap_or_else(chrono::Utc::now)
        .format("%a, %d %b %Y %H:%M:%S GMT")
        .to_string()
}

fn session_cookie(token: &str, max_age: u64, exp: u64, secure: bool) -> String {
    let mut cookie = format!(
        "{SESSION_COOKIE}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age}; Expires={}",
        cookie_expires(exp)
    );
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

async fn no_store(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    apply_no_store(resp.headers_mut());
    resp
}

fn apply_no_store(headers: &mut HeaderMap) {
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store, no-cache, must-revalidate"),
    );
    headers.insert(header::PRAGMA, header::HeaderValue::from_static("no-cache"));
}

async fn auth_me(State(st): State<WebState>, headers: HeaderMap) -> Json<Value> {
    let authenticated = is_authenticated(&st, &headers);
    Json(json!({
        "ok": true,
        "authenticated": authenticated,
        "subject": if authenticated { Some("admin") } else { None }
    }))
}

async fn require_auth(
    State(st): State<WebState>,
    req: Request,
    next: Next,
) -> Response {
    if is_authenticated(&st, req.headers()) {
        next.run(req).await
    } else {
        ApiError::unauthorized("authentication required").into_response()
    }
}

fn sign_session(key: &[u8; 32], exp: u64) -> String {
    let payload = json!({"sub": "admin", "exp": exp}).to_string();
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload.as_bytes());
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac key");
    mac.update(payload_b64.as_bytes());
    let sig = mac.finalize().into_bytes();
    format!("{payload_b64}.{}", URL_SAFE_NO_PAD.encode(sig))
}

fn verify_session(key: &[u8; 32], token: &str) -> bool {
    let Some((payload_b64, sig_b64)) = token.split_once('.') else {
        return false;
    };
    let Ok(sig) = URL_SAFE_NO_PAD.decode(sig_b64) else {
        return false;
    };
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac key");
    mac.update(payload_b64.as_bytes());
    if !bool::from(mac.verify_slice(&sig).is_ok()) {
        return false;
    }
    let Ok(payload) = URL_SAFE_NO_PAD.decode(payload_b64) else {
        return false;
    };
    let Ok(v) = serde_json::from_slice::<Value>(&payload) else {
        return false;
    };
    let exp = v.get("exp").and_then(Value::as_u64).unwrap_or(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    exp > now
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    for value in headers.get_all(header::COOKIE).iter() {
        let Ok(s) = value.to_str() else { continue };
        for part in s.split(';') {
            let part = part.trim();
            if let Some((k, v)) = part.split_once('=') {
                if k.trim() == name {
                    return Some(v.trim().to_string());
                }
            }
        }
    }
    None
}

fn is_authenticated(st: &WebState, headers: &HeaderMap) -> bool {
    cookie_value(headers, SESSION_COOKIE)
        .map(|tok| verify_session(&st.session_key, &tok))
        .unwrap_or(false)
}

// ---------- Nodes ----------

async fn list_nodes(State(st): State<WebState>) -> ApiResult {
    let nodes = st
        .nodes
        .list_nodes()
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(json!({"ok": true, "nodes": nodes})))
}

#[derive(Deserialize)]
struct CreateNodeBody {
    kind: Option<String>,
    target: Option<String>,
    host: Option<String>,
    port: Option<u16>,
    user: Option<String>,
    secret_name: Option<String>,
    proxy_jump: Option<String>,
    default_cwd: Option<String>,
    description: Option<String>,
    tags: Option<Vec<String>>,
    enabled: Option<bool>,
    safety_profile: Option<String>,
    allowed_paths: Option<Vec<String>>,
}

async fn create_node(
    State(st): State<WebState>,
    Json(body): Json<CreateNodeBody>,
) -> Result<Response, ApiError> {
    let kind = body.kind.as_deref().unwrap_or("ssh");
    if kind != "ssh" {
        return Err(ApiError::bad(
            "Web UI can create ssh nodes directly; InstaBox machines are discovered from vault instabox_token secrets",
        ));
    }
    let host = body
        .host
        .filter(|h| !h.trim().is_empty())
        .ok_or_else(|| ApiError::bad("host is required"))?;
    let secret_name = body
        .secret_name
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| ApiError::bad("secret_name is required"))?;
    let rec = st
        .nodes
        .add_ssh(
            body.target,
            host,
            body.port,
            body.user,
            secret_name,
            body.proxy_jump,
            body.default_cwd,
            body.description,
            body.tags.unwrap_or_default(),
            body.safety_profile,
            body.allowed_paths.unwrap_or_default(),
            body.enabled.unwrap_or(true),
        )
        .map_err(ApiError::bad)?;
    Ok((StatusCode::CREATED, Json(json!({"ok": true, "node": rec}))).into_response())
}

async fn get_node(
    State(st): State<WebState>,
    Path(target): Path<String>,
) -> ApiResult {
    let nodes = st
        .nodes
        .list_nodes()
        .await
        .map_err(ApiError::internal)?;
    let node = nodes
        .into_iter()
        .find(|n| n.target == target)
        .ok_or_else(|| ApiError::not_found(format!("node '{target}' not found")))?;
    Ok(Json(json!({"ok": true, "node": node})))
}

#[derive(Deserialize, Default)]
struct WebNodePatch {
    description: Option<String>,
    tags: Option<Vec<String>>,
    enabled: Option<bool>,
    safety_profile: Option<String>,
    allowed_paths: Option<Vec<String>>,
    config: Option<Value>,
    host: Option<String>,
    port: Option<u16>,
    user: Option<String>,
    secret_name: Option<String>,
    proxy_jump: Option<String>,
    default_cwd: Option<String>,
}

async fn patch_node(
    State(st): State<WebState>,
    Path(target): Path<String>,
    Json(body): Json<WebNodePatch>,
) -> ApiResult {
    let mut cfg = serde_json::Map::new();
    if let Some(v) = body.config {
        if let Value::Object(m) = v {
            for (k, val) in m {
                cfg.insert(k, val);
            }
        }
    }
    if let Some(h) = body.host {
        cfg.insert("host".into(), json!(h));
    }
    if let Some(p) = body.port {
        cfg.insert("port".into(), json!(p));
    }
    if let Some(u) = body.user {
        cfg.insert("user".into(), json!(u));
    }
    if let Some(s) = body.secret_name {
        cfg.insert("secret_name".into(), json!(s));
    }
    if let Some(p) = body.proxy_jump {
        cfg.insert(
            "proxy_jump".into(),
            if p.trim().is_empty() { Value::Null } else { json!(p.trim()) },
        );
    }
    if let Some(d) = body.default_cwd {
        cfg.insert(
            "default_cwd".into(),
            if d.trim().is_empty() { Value::Null } else { json!(d.trim()) },
        );
    }
    let patch = NodePatch {
        description: body.description,
        tags: body.tags,
        enabled: body.enabled,
        safety_profile: body.safety_profile,
        allowed_paths: body.allowed_paths,
        config: if cfg.is_empty() {
            None
        } else {
            Some(Value::Object(cfg))
        },
    };
    // Web UI is the privileged path: relaxation is allowed here.
    let rec = st
        .nodes
        .update_node(&target, patch, true)
        .await
        .map_err(ApiError::bad)?;
    Ok(Json(json!({"ok": true, "node": rec})))
}

async fn delete_node(
    State(st): State<WebState>,
    Path(target): Path<String>,
) -> ApiResult {
    let removed = st
        .nodes
        .remove_node(&target)
        .await
        .map_err(ApiError::bad)?;
    if !removed {
        return Err(ApiError::not_found(format!("node '{target}' not found")));
    }
    Ok(Json(json!({"ok": true, "target": target, "removed": true})))
}

async fn test_node(
    State(st): State<WebState>,
    Path(target): Path<String>,
) -> ApiResult {
    let result = st.nodes.test_node(&target).await.map_err(ApiError::bad)?;
    Ok(Json(result))
}

async fn node_action(
    State(st): State<WebState>,
    Path(target): Path<String>,
    Json(mut body): Json<Value>,
) -> ApiResult {
    let action = body
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::bad("action is required"))?
        .to_string();
    if let Some(obj) = body.as_object_mut() {
        obj.remove("action");
    }
    let result = st
        .nodes
        .instabox_node_action(&target, &action, body)
        .await
        .map_err(ApiError::bad)?;
    Ok(Json(result))
}

// ---------- Vault ----------

async fn list_vault(State(st): State<WebState>) -> ApiResult {
    let secrets = st.vault.list().map_err(ApiError::internal)?;
    let warden_cfg = warden::public_config(&st.vault).map_err(ApiError::internal)?;
    Ok(Json(json!({"ok": true, "secrets": secrets, "warden": warden_cfg})))
}

#[derive(Deserialize)]
struct CreateSecretBody {
    name: String,
    kind: String,
    secret: String,
}

async fn create_secret(
    State(st): State<WebState>,
    Json(body): Json<CreateSecretBody>,
) -> Result<Response, ApiError> {
    let kind = SecretKind::parse(&body.kind).map_err(ApiError::bad)?;
    let meta = st
        .vault
        .create(&body.name, kind, &body.secret)
        .map_err(ApiError::bad)?;
    let _ = warden::push_after_change(&st.vault, &meta, &body.secret).await;
    let meta = latest_meta(&st, &meta.id).unwrap_or(meta);
    Ok((StatusCode::CREATED, Json(json!({"ok": true, "secret": meta}))).into_response())
}

async fn get_secret(
    State(st): State<WebState>,
    Path(id): Path<String>,
) -> ApiResult {
    let row = st
        .store
        .get_secret_row(&id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::not_found("secret not found"))?;
    Ok(Json(json!({"ok": true, "secret": row.meta})))
}

#[derive(Deserialize)]
struct UpdateSecretBody {
    name: Option<String>,
    kind: Option<String>,
    secret: Option<String>,
}

async fn update_secret(
    State(st): State<WebState>,
    Path(id): Path<String>,
    Json(body): Json<UpdateSecretBody>,
) -> ApiResult {
    let kind = match body.kind.as_deref() {
        Some(k) => Some(SecretKind::parse(k).map_err(ApiError::bad)?),
        None => None,
    };
    let meta = st
        .vault
        .update(
            &id,
            body.name.as_deref(),
            kind,
            body.secret.as_deref(),
        )
        .map_err(ApiError::bad)?;
    if let Ok(plain) = st.vault.get_secret_by_id(&id) {
        let _ = warden::push_after_change(&st.vault, &meta, &plain).await;
    }
    let meta = latest_meta(&st, &id).unwrap_or(meta);
    Ok(Json(json!({"ok": true, "secret": meta})))
}

async fn delete_secret(
    State(st): State<WebState>,
    Path(id): Path<String>,
) -> ApiResult {
    let existing = st
        .store
        .get_secret_row(&id)
        .map_err(ApiError::internal)?;
    let Some(existing) = existing else {
        return Err(ApiError::not_found("secret not found"));
    };
    let removed = st.vault.delete(&id).map_err(ApiError::bad)?;
    if removed.is_none() {
        return Err(ApiError::not_found("secret not found"));
    }
    warden::delete_remote(&st.vault, &existing.meta).await;
    Ok(Json(json!({"ok": true, "id": id, "deleted": true})))
}

fn latest_meta(st: &WebState, id: &str) -> Option<SecretMeta> {
    st.store
        .get_secret_row(id)
        .ok()
        .flatten()
        .map(|r| r.meta)
}

async fn get_warden_config(State(st): State<WebState>) -> ApiResult {
    let cfg = warden::public_config(&st.vault).map_err(ApiError::internal)?;
    Ok(Json(json!({"ok": true, "config": cfg})))
}

async fn save_warden_config(
    State(st): State<WebState>,
    Json(input): Json<WardenConfigInput>,
) -> ApiResult {
    let cfg = warden::save_config(&st.vault, input).map_err(ApiError::bad)?;
    Ok(Json(json!({"ok": true, "config": cfg})))
}

async fn sync_warden(State(st): State<WebState>) -> ApiResult {
    let report = warden::sync_both(&st.vault)
        .await
        .map_err(ApiError::bad)?;
    Ok(Json(json!({"ok": report.ok, "report": report})))
}

// ---------- Activity / Settings ----------

#[derive(Deserialize)]
struct AuditQuery {
    target: Option<String>,
    tool: Option<String>,
    limit: Option<usize>,
}

async fn query_audit(
    State(st): State<WebState>,
    Query(q): Query<AuditQuery>,
) -> ApiResult {
    let target = q.target.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let tool = q.tool.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let logs = st
        .store
        .query_audit(target, tool, q.limit.unwrap_or(200))
        .map_err(ApiError::internal)?;
    Ok(Json(json!({"ok": true, "logs": logs})))
}

async fn list_jobs(State(st): State<WebState>) -> ApiResult {
    let jobs = st.nodes.list_all_jobs().await;
    Ok(Json(json!({"ok": true, "jobs": jobs})))
}

#[derive(Deserialize, Default)]
struct KillJobBody {
    target: Option<String>,
}

async fn kill_job(
    State(st): State<WebState>,
    Path(id): Path<String>,
    body: Option<Json<KillJobBody>>,
) -> ApiResult {
    let target = body.and_then(|Json(b)| b.target);
    let result = st
        .nodes
        .kill_job(&id, target.as_deref())
        .await
        .map_err(ApiError::bad)?;
    Ok(Json(json!({"ok": true, "job": result})))
}

async fn settings(State(st): State<WebState>) -> ApiResult {
    let mcp_url = format!("{}/mcp", st.public_url);
    Ok(Json(json!({
        "ok": true,
        "name": "hajimi-paw",
        "version": st.version,
        "public_url": st.public_url,
        "mcp_url": mcp_url,
        "oauth": {
            "issuer": st.public_url,
            "resource": mcp_url,
            "scopes": ["mcp"],
            "protected_resource_metadata": format!("{}/.well-known/oauth-protected-resource", st.public_url),
        },
        "state_dir": st.nodes.state_dir.to_string_lossy(),
        "instabox_api_base": st.nodes.instabox_base,
        "vault_warden": warden::public_config(&st.vault).ok(),
        "health": {
            "ok": true,
            "version": st.version
        }
    })))
}

async fn api_health(State(st): State<WebState>) -> Json<Value> {
    Json(json!({
        "ok": true,
        "name": "hajimi-paw",
        "version": st.version,
        "status": "healthy"
    }))
}

// ---------- Static embedded Web UI ----------

async fn index() -> Response {
    serve_asset("index.html")
}

async fn asset(Path(path): Path<String>) -> Response {
    serve_asset(&path)
}

async fn spa_fallback(uri: Uri) -> Response {
    if uri.path().starts_with("/api/") {
        return ApiError::not_found("API route not found").into_response();
    }
    serve_asset("index.html")
}

fn serve_asset(path: &str) -> Response {
    let clean = path.trim_start_matches('/');
    let Some(file) = Assets::get(clean) else {
        return (StatusCode::NOT_FOUND, "asset not found").into_response();
    };
    let mime = if clean.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if clean.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if clean.ends_with(".js") {
        "application/javascript; charset=utf-8"
    } else if clean.ends_with(".svg") {
        "image/svg+xml"
    } else if clean.ends_with(".json") {
        "application/json"
    } else if clean.ends_with(".png") {
        "image/png"
    } else {
        "application/octet-stream"
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime)
        .header(header::CACHE_CONTROL, "no-cache")
        .body(Body::from(file.data.to_vec()))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// Test helper: parse query strings into key/value pairs (kept for unit tests).
#[allow(dead_code)]
pub fn parse_query(raw: &str) -> Vec<(String, String)> {
    form_urlencoded::parse(raw.as_bytes())
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// Generate a random session secret persisted under the state dir when no
/// environment override is configured. Returns bytes suitable for HMAC keying.
pub fn load_or_create_session_secret(
    state_dir: &std::path::Path,
    env_override: Option<&str>,
) -> Result<Vec<u8>, String> {
    if let Some(v) = env_override.filter(|s| !s.is_empty()) {
        return Ok(v.as_bytes().to_vec());
    }
    let path = state_dir.join("web_session.key");
    if let Ok(existing) = std::fs::read(&path) {
        if existing.len() >= 32 {
            return Ok(existing);
        }
    }
    let mut key = vec![0u8; 32];
    aes_gcm::aead::OsRng.fill_bytes(&mut key);
    std::fs::write(&path, &key).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_roundtrip_and_tamper_rejected() {
        let key = [7u8; 32];
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let token = sign_session(&key, now + 60);
        assert!(verify_session(&key, &token));
        assert!(!verify_session(&[8u8; 32], &token));
        assert!(!verify_session(&key, &format!("{token}x")));
        assert!(!verify_session(&key, "garbage"));
        let expired = sign_session(&key, now.saturating_sub(10));
        assert!(!verify_session(&key, &expired));
    }

    #[test]
    fn password_hash_is_constant_time_equal_for_same_password() {
        let a: [u8; 32] = Sha256::digest(b"secret-password").into();
        let b: [u8; 32] = Sha256::digest(b"secret-password").into();
        let c: [u8; 32] = Sha256::digest(b"other-password").into();
        assert!(bool::from(a.ct_eq(&b)));
        assert!(!bool::from(a.ct_eq(&c)));
    }

    #[test]
    fn cookie_and_query_parsing() {
        assert_eq!(
            cookie_value(&HeaderMap::new(), "hp_session"),
            None
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            header::HeaderValue::from_static("foo=bar; hp_session=abc.def; x=y"),
        );
        assert_eq!(cookie_value(&headers, "hp_session").as_deref(), Some("abc.def"));
        let q = parse_query("target=ib%3Abox&tool=shell_exec");
        assert_eq!(q.len(), 2);
    }

    #[test]
    fn session_cookie_attributes_and_secure_flag() {
        let expires = 1_800_000_000u64;
        let plain = session_cookie("tok", SESSION_TTL_SECS, expires, false);
        assert!(plain.contains("HttpOnly"));
        assert!(plain.contains("SameSite=Lax"));
        assert!(plain.contains(&format!("Max-Age={SESSION_TTL_SECS}")));
        assert!(plain.contains("Expires="));
        assert!(!plain.contains("Secure"));

        let secure = session_cookie("tok", SESSION_TTL_SECS, expires, true);
        assert!(secure.ends_with("; Secure"));
    }

    async fn test_state(public_url: &str) -> WebState {
        let dir = std::env::temp_dir().join(format!(
            "hajimi-paw-web-test-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(Store::open(&dir.join("test.db")).unwrap());
        let vault = Arc::new(Vault::new(store.clone(), [3u8; 32]));
        let nodes = NodeManager::new(
            store.clone(),
            vault.clone(),
            dir.clone(),
            dir.to_string_lossy().to_string(),
            "http://127.0.0.1:1".to_string(),
        )
        .await
        .unwrap();
        WebState::new(
            nodes,
            vault,
            store,
            public_url.to_string(),
            "test".to_string(),
            "secret-password",
            b"test-session-secret",
        )
    }

    #[tokio::test]
    async fn login_sets_persistent_cookie_with_secure_on_https() {
        let st = test_state("https://hub.example.com").await;
        let resp = login(
            State(st),
            HeaderMap::new(),
            Json(LoginBody {
                password: "secret-password".to_string(),
            }),
        )
        .await
        .unwrap();
        let cookie = resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Lax"));
        assert!(cookie.contains(&format!("Max-Age={SESSION_TTL_SECS}")));
        assert!(cookie.contains("Expires="));
        assert!(cookie.contains("; Secure"));
    }

    #[tokio::test]
    async fn auth_me_includes_no_store_headers() {
        let st = test_state("https://hub.example.com").await;
        let app = router(st);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = mcp_server_core::axum::serve(listener, app).await;
        });
        let resp = reqwest::get(format!("http://{addr}/api/auth/me"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .unwrap()
                .to_str()
                .unwrap(),
            "no-store, no-cache, must-revalidate"
        );
        assert_eq!(
            resp.headers().get(header::PRAGMA).unwrap().to_str().unwrap(),
            "no-cache"
        );
        server.abort();
    }
}
