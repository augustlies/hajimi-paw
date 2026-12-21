mod audit;
mod backend;
mod config;
mod db;
mod jobs;
mod nodes;
mod output;
mod safety;
mod tools;
mod util;
mod vault;
mod web;

use audit::Audit;
use db::Store;
use mcp_server_core::axum::Json;
use mcp_server_core::axum::extract::Request;
use mcp_server_core::axum::http::header;
use mcp_server_core::axum::middleware::{self, Next};
use mcp_server_core::axum::response::Response;
use mcp_server_core::axum::routing::get;
use mcp_server_core::config::{CoreConfig, EnvReader};
use mcp_server_core::credential::PasswordVerifier;
use mcp_server_core::oauth::AuthState;
use mcp_server_core::service::{HttpSettings, ServiceContext, mcp_service};
use mcp_server_core::{observability, server, shutdown_signal, tls};
use nodes::NodeManager;
use secrecy::ExposeSecret;
use serde_json::json;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use vault::Vault;

const VERSION: &str = env!("CARGO_PKG_VERSION");

async fn jsonify_mcp_post(req: Request, next: Next) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let res = next.run(req).await;
    if method != mcp_server_core::axum::http::Method::POST || path != "/mcp" {
        return res;
    }
    let is_sse = res
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/event-stream"));
    if !is_sse {
        return res;
    }
    let (mut parts, body) = res.into_parts();
    let bytes = match mcp_server_core::axum::body::to_bytes(body, 16 * 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => {
            return Response::builder()
                .status(500)
                .body(mcp_server_core::axum::body::Body::empty())
                .unwrap();
        }
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut payloads: Vec<String> = Vec::new();
    for block in text.split("\n\n") {
        let mut data_lines = Vec::new();
        for line in block.lines() {
            if let Some(d) = line.strip_prefix("data:") {
                let d = d.trim_start();
                if !d.is_empty() {
                    data_lines.push(d);
                }
            }
        }
        if !data_lines.is_empty() {
            let joined = data_lines.join("\n");
            if serde_json::from_str::<serde_json::Value>(&joined).is_ok() {
                payloads.push(joined);
            }
        }
    }
    if payloads.len() == 1 {
        let payload = payloads.pop().unwrap();
        parts.headers.remove(header::CONTENT_LENGTH);
        parts.headers.insert(
            header::CONTENT_TYPE,
            mcp_server_core::axum::http::HeaderValue::from_static("application/json"),
        );
        if let Ok(v) =
            mcp_server_core::axum::http::HeaderValue::from_str(&payload.len().to_string())
        {
            parts.headers.insert(header::CONTENT_LENGTH, v);
        }
        Response::from_parts(parts, mcp_server_core::axum::body::Body::from(payload))
    } else {
        Response::from_parts(parts, mcp_server_core::axum::body::Body::from(bytes))
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "hajimi-paw {VERSION}\n\nUsage: hajimi-paw\n\nSingle-binary MCP Hub + embedded Web UI.\nConfigure via HAJIMI_PAW_* / legacy GEMINI_MCP_* environment variables\n(see .env.example). Required: OAUTH_SIGNING_KEY, OAUTH_ADMIN_PASSWORD, PUBLIC_URL.\nDefault bind: 127.0.0.1:8787"
        );
        return Ok(());
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("hajimi-paw {VERSION}");
        return Ok(());
    }
    mcp_server_core::install_crypto_provider();
    let mut env = EnvReader::new(|key: &str| {
        config::core_env(key).or_else(|| (key == "BIND_ADDR").then(|| "127.0.0.1:8787".into()))
    });
    let Some(core) = CoreConfig::from_env(&mut env, "hajimi-paw", "hajimi_paw") else {
        anyhow::bail!("configuration errors: {}", env.errors.join("; "));
    };
    if !core.bind_addr.ip().is_loopback() && !config::allow_non_loopback() {
        anyhow::bail!(
            "BIND_ADDR must be loopback-only unless HAJIMI_PAW_ALLOW_NON_LOOPBACK=true"
        );
    }
    let password = env
        .secret_required("OAUTH_ADMIN_PASSWORD")
        .ok_or_else(|| anyhow::anyhow!("OAUTH_ADMIN_PASSWORD is required"))?;
    if password.expose_secret().chars().count() < 12 || password.expose_secret().trim().is_empty() {
        anyhow::bail!(
            "OAUTH_ADMIN_PASSWORD must be at least 12 characters and not only whitespace"
        );
    }
    let verifier = Arc::new(PasswordVerifier::new(password.clone()));
    let auth = AuthState::new(core.oauth.clone(), &["mcp"], verifier);

    let state = config::state_dir();
    tokio::fs::create_dir_all(&state).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).await?;
    }

    let store = Arc::new(Store::open(&state.join("hajimi-paw.db")).map_err(anyhow::Error::msg)?);
    let vault = Arc::new(Vault::from_env(store.clone(), &state).map_err(anyhow::Error::msg)?);
    let max_audit = config::env_u64("AUDIT_MAX_BYTES", 50 * 1024 * 1024);
    let audit = Audit::with_store(&state, max_audit, store.clone()).await?;
    let nodes = NodeManager::new(
        store.clone(),
        vault.clone(),
        state.clone(),
        config::default_cwd(),
        config::instabox_api_base(),
    )
    .await
    .map_err(anyhow::Error::msg)?;
    let tool_state = Arc::new(tools::Tools::new(audit, nodes.clone()));

    let session_secret = web::load_or_create_session_secret(
        &state,
        config::web_session_key_env().as_deref(),
    )
    .map_err(anyhow::Error::msg)?;
    let web_state = web::WebState::new(
        nodes,
        vault,
        store,
        core.public_url.clone(),
        VERSION.to_string(),
        password.expose_secret(),
        &session_secret,
    );

    let shutdown: CancellationToken = shutdown_signal();
    let ctx = ServiceContext {
        http: HttpSettings::from_core(&core),
        shutdown: shutdown.clone(),
    };
    let service_router = mcp_service(&ctx, {
        let tool_state = tool_state.clone();
        move || Ok(tool_state.as_ref().clone())
    });
    let mut app = server::build_app(auth, vec![("mcp", service_router)]);
    app = app.merge(web::router(web_state));
    let public_url = core.public_url.clone().trim_end_matches('/').to_string();
    app = app
        .route(
            "/health",
            get(|| async {
                (
                    mcp_server_core::axum::http::StatusCode::OK,
                    format!("ok hajimi-paw {VERSION}"),
                )
            }),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(move || {
                let public_url = public_url.clone();
                async move {
                    Json(json!({
                        "resource": format!("{public_url}/mcp"),
                        "authorization_servers": [public_url],
                        "bearer_methods_supported": ["header"],
                        "scopes_supported": ["mcp"]
                    }))
                }
            }),
        );
    app = app.layer(middleware::from_fn(jsonify_mcp_post));
    let _logs = observability::init(&core.observability)?;
    tracing::info!(version = VERSION, bind = %core.bind_addr, "starting hajimi-paw");
    tls::serve(app, core.bind_addr, core.tls, shutdown).await?;
    Ok(())
}
