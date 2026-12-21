# hajimi-paw (哈基米之爪) v2.0

A single-binary Rust MCP Hub + embedded Web Management Panel for controlling:

- **Local host** (`local` — the Hub machine itself)
- **Remote Linux VPS nodes over zero-touch SSH** (`ssh` — no agent on the target, supports `ProxyJump`)
- **Cloud sandboxes via provider API** (`instabox` — built-in provider, multiple API tokens)

MCP authentication, Streamable HTTP, DCR/PKCE, bearer protection, audit logging, and the HTTP JSON compatibility middleware (`jsonify_mcp_post`) are built on `mcp-server-core 0.4.0` / `rmcp 3.9.0`.

## Features

- **Encrypted Vault** — AES-256-GCM at rest in local SQLite. Secret kinds: `ssh_key`, `ssh_password`, `instabox_token`, `generic`. Masked previews only; raw values never leave the vault in MCP responses, audit logs, or UI list endpoints.
- **Optional bidirectional Vaultwarden sync** — disabled by default; configure a bot account in the Vault tab. Offline/misconfigured Vaultwarden never blocks local vault/node operations.
- **Multi-node safety profiles** — per-node `enabled` switch, `readonly` / `guarded` (default) / `full` profiles, optional `allowed_paths`, and anti-suicide/destructive command guards from `safety.rs`.
- **Chat-Ops security boundary** — MCP `node_manage` can add/update/test/remove SSH nodes using Vault secret names, but cannot weaken `safety_profile`, clear/expand `allowed_paths`, or create `full` nodes. Relaxation is only possible through the Web UI.
- **14 MCP tools** — all 10 original host tools plus `node_list`, `node_manage`, `sandbox_manage`, and `node_transfer` (direct local/SCP paths where possible, Hub relay otherwise).
- **Embedded dark Web UI** — served at `/` from the single binary (`rust-embed`): login, Nodes / Vault / Activity / Settings tabs, right-side slide-over drawer, dynamic ASCII wave canvas, and a static-background toggle.

## Build & test

```sh
# Web UI is prebuilt into web/dist; rebuild after editing web/src:
(cd web && npm run build)

cargo test
cargo build --release

# Optional repeatable smoke check (local temporary state + OAuth + MCP + Web CRUD):
./scripts/smoke.sh 18787
```

The release profile uses LTO, symbol stripping, and size optimization. The embedded UI source lives in `web/` and compiles to `web/dist/` (inlined HTML/CSS/JS for a minimal bundle).

## Run locally

```sh
export PUBLIC_URL=http://127.0.0.1:18787
export BIND_ADDR=127.0.0.1:18787
export INSECURE_HTTP=true
export TRUSTED_PROXIES=127.0.0.1
export OAUTH_SIGNING_KEY=$(openssl rand -hex 32)
export OAUTH_ADMIN_PASSWORD='a local password with 12+ chars'
export HAJIMI_PAW_STATE_DIR="$HOME/.local/state/hajimi-paw"
export HAJIMI_PAW_DEFAULT_CWD="$HOME"
target/release/hajimi-paw
```

- MCP endpoint: `POST /mcp` (OAuth 2.1: `/register`, `/authorize`, `/token`)
- Web UI: `http://127.0.0.1:18787/` — sign in with `OAUTH_ADMIN_PASSWORD`
- Public endpoints: `/health`, `/api/health`, `/.well-known/oauth-protected-resource`
- State directory contains `hajimi-paw.db` (SQLite), `audit.log` (JSONL), `vault.key`, and `web_session.key`.

Binding is refused on non-loopback addresses unless `HAJIMI_PAW_ALLOW_NON_LOOPBACK=true` is set explicitly (for example in an isolated Docker network).

## MCP tools

| Tool | Purpose |
| --- | --- |
| `shell_exec`, `job_start`, `job_output`, `job_kill`, `job_list` | Run commands and manage persistent background jobs (supports optional `target`, default `local`). |
| `file_read`, `file_write`, `file_edit`, `dir_list`, `system_info` | File/directory/system operations; `file_write` keeps a `.bak` backup; `allowed_paths` is enforced. |
| `node_list` | List Local, SSH, and dynamically discovered InstaBox machines. |
| `node_manage` | `add_ssh` (Vault `secret_name` only), `update`, `test`, `remove`; Chat-Ops cannot relax safety restrictions. |
| `sandbox_manage` | InstaBox `list_templates`, `create`, `wake`, `start`, `stop`, `suspend`, `snapshot`, `fork`, `delete` using a Vault `instabox_token`. |
| `node_transfer` | Transfer files between nodes without passing content through the LLM; local↔local and local↔SSH use direct paths, otherwise Hub relay. |

Every tool call is audited to both `audit.log` and SQLite `audit_logs` with target, caller subject, duration, and secret redaction.

## Configuration

Use `HAJIMI_PAW_*` (preferred) or legacy `GEMINI_MCP_*`; plain unprefixed keys are also accepted for `mcp-server-core` compatibility. See `.env.example` for the full list.

Key variables:

| Variable | Default / notes |
| --- | --- |
| `PUBLIC_URL` | Public origin used in OAuth metadata and UI settings. |
| `BIND_ADDR` | `127.0.0.1:8787`. |
| `HAJIMI_PAW_ALLOW_NON_LOOPBACK` | `false`; required for non-loopback binds. |
| `OAUTH_SIGNING_KEY`, `OAUTH_ADMIN_PASSWORD` | Required; password must be ≥12 non-whitespace chars. |
| `HAJIMI_PAW_STATE_DIR` | `~/.local/state/hajimi-paw`. |
| `HAJIMI_PAW_DEFAULT_CWD` | `$HOME` on the local node. |
| `HAJIMI_PAW_VAULT_KEY` | 32-byte hex/base64; otherwise generated in `<state_dir>/vault.key` (`0600`). |
| `HAJIMI_PAW_INSTABOX_API_BASE` | `https://api.instabox.sh/v1`. |
| `HAJIMI_PAW_AUDIT_MAX_BYTES` | `52428800` (50 MiB) with rotation. |
| `HAJIMI_PAW_BLOCK_OPENBOT_UNTIL` | `2026-12-25`. |

## Safety notes

- `readonly` allows only `file_read`, `dir_list`, `system_info`, `job_list`, `job_output`.
- `guarded` (default) adds the anti-suicide / destructive command guard.
- `full` is intended for disposable sandboxes; create/relax it only in the Web UI.
- `node_transfer` rejects `readonly` nodes on both ends and enforces `allowed_paths`.
- Remote jobs infer their node from the persisted job record when `target` is omitted.
- Child processes have `HAJIMI_PAW_*` environment variables stripped.

## License

MIT License — see [LICENSE](./LICENSE).
