#!/usr/bin/env bash
set -euo pipefail
port=${1:-18787}
base="http://127.0.0.1:$port"
work=$(mktemp -d)
server=""
cleanup() {
  if [ -n "$server" ]; then
    kill "$server" 2>/dev/null || true
    wait "$server" 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

export PUBLIC_URL="https://paw.example.test"
export BIND_ADDR="127.0.0.1:$port"
export INSECURE_HTTP=true
export TRUSTED_PROXIES=127.0.0.1
export OAUTH_SIGNING_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export OAUTH_ADMIN_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
export HAJIMI_PAW_STATE_DIR="$work/state"
export HAJIMI_PAW_DEFAULT_CWD="$work"

"${BIN:-target/release/hajimi-paw}" >"$work/server.log" 2>&1 &
server=$!
ready=0
for _ in $(seq 1 120); do
  if curl -fsS "$base/health" >/dev/null 2>&1; then ready=1; break; fi
  if ! kill -0 "$server" 2>/dev/null; then break; fi
  sleep .1
done
if [ "$ready" != "1" ]; then
  echo "server failed to start; log:" >&2
  cat "$work/server.log" >&2
  exit 1
fi

python3 - "$base" "$work" "$OAUTH_ADMIN_PASSWORD" <<'PY'
import base64, hashlib, html.parser, json, os, sys, time, urllib.parse, urllib.request, urllib.error, uuid

base, work, password = sys.argv[1:]

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

opener = urllib.request.build_opener(NoRedirect)

def req(path, data=None, headers=None, method=None):
    r = urllib.request.Request(base + path, data=data, headers=headers or {}, method=method)
    try:
        with opener.open(r) as x:
            return x.status, x.read(), dict(x.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)

# --- Health & embedded Web UI ---
status, body, _ = req('/health')
assert status == 200 and b'hajimi-paw' in body, (status, body)
status, ui_raw, h = req('/')
assert status == 200 and 'text/html' in next((v for k, v in h.items() if k.lower() == 'content-type'), ''), (status, h)
ui_html = ui_raw.decode()
for marker in ['wave-canvas', 'tab-nodes', 'tab-vault', 'tab-activity', 'tab-settings', 'drawer']:
    assert marker in ui_html, f'Web UI missing {marker}'
assert '/*__INLINE_' not in ui_html, 'Web UI assets were not inlined/built'
status, asset, _ = req('/assets/app.js')
assert status == 200 and b'WaveField' in asset
status, body, _ = req('/api/health')
assert status == 200 and json.loads(body)['name'] == 'hajimi-paw'

# --- Web UI session auth & REST CRUD ---
status, body, _ = req('/api/nodes')
assert status == 401, (status, body)
wrong = json.dumps({'password': 'definitely-wrong-password'}).encode()
status, body, _ = req('/api/auth/login', wrong, {'content-type': 'application/json'}, 'POST')
assert status == 401, (status, body)
status, body, headers = req('/api/auth/login', json.dumps({'password': password}).encode(), {'content-type': 'application/json'}, 'POST')
assert status == 200, (status, body)
cookie = next((v for k, v in headers.items() if k.lower() == 'set-cookie'), '')
assert 'hp_session=' in cookie and 'HttpOnly' in cookie and 'SameSite=Lax' in cookie, cookie
auth = {'Cookie': cookie.split(';', 1)[0]}
status, body, _ = req('/api/auth/me', headers=auth)
assert status == 200 and json.loads(body)['authenticated'] is True

status, body, _ = req('/api/nodes', headers=auth)
assert status == 200, (status, body)
nodes = json.loads(body)['nodes']
assert any(n['target'] == 'local' and n['kind'] == 'local' for n in nodes), nodes

status, body, _ = req('/api/vault', headers=auth)
assert status == 200, (status, body)
assert json.loads(body)['secrets'] == []

secret_value = '-----BEGIN OPENSSH PRIVATE KEY-----\nSMOKE-TEST-NOT-A-REAL-KEY\n-----END OPENSSH PRIVATE KEY-----\n'
status, body, _ = req('/api/vault', json.dumps({
    'name': 'smoke-ssh-key', 'kind': 'ssh_key', 'secret': secret_value
}).encode(), {**auth, 'content-type': 'application/json'}, 'POST')
assert status == 201, (status, body)
secret = json.loads(body)['secret']
assert secret['name'] == 'smoke-ssh-key' and secret['kind'] == 'ssh_key'
assert secret_value not in body.decode()
assert secret['masked_preview']

status, body, _ = req('/api/vault', headers=auth)
vault_json = json.loads(body)['secrets']
assert len(vault_json) == 1 and secret_value not in body.decode()

# Web UI can create and delete an SSH node referencing the Vault secret.
status, body, _ = req('/api/nodes', json.dumps({
    'kind': 'ssh', 'target': 'smoke-vps', 'host': '203.0.113.10', 'port': 22,
    'user': 'root', 'secret_name': 'smoke-ssh-key', 'proxy_jump': '',
    'description': 'Smoke test node', 'tags': ['smoke'],
    'safety_profile': 'readonly', 'allowed_paths': ['/srv/app'], 'enabled': True
}).encode(), {**auth, 'content-type': 'application/json'}, 'POST')
assert status == 201, (status, body)
node = json.loads(body)['node']
assert node['target'] == 'smoke-vps' and node['safety_profile'] == 'readonly'
node_enc = urllib.parse.quote('smoke-vps', safe='')
status, body, _ = req(f'/api/nodes/{node_enc}', json.dumps({
    'description': 'Updated smoke node', 'tags': ['smoke', 'prod'],
    'safety_profile': 'guarded', 'allowed_paths': []
}).encode(), {**auth, 'content-type': 'application/json'}, 'PATCH')
assert status == 200, (status, body)
updated = json.loads(body)['node']
assert updated['safety_profile'] == 'guarded' and updated['allowed_paths'] == []
status, body, _ = req('/api/nodes', headers=auth)
assert any(n['target'] == 'smoke-vps' and n['enabled'] for n in json.loads(body)['nodes'])
status, body, _ = req(f'/api/nodes/{node_enc}', headers=auth, method='DELETE')
assert status == 200, (status, body)
status, body, _ = req(f'/api/vault/{urllib.parse.quote(secret["id"], safe="")}', headers=auth, method='DELETE')
assert status == 200, (status, body)
status, body, _ = req('/api/vault', headers=auth)
assert json.loads(body)['secrets'] == []
status, body, _ = req('/api/audit?limit=5', headers=auth)
assert status == 200, (status, body)

# --- OAuth 2.1 DCR + PKCE + owner login, MCP tools ---
resource = 'https://paw.example.test/mcp'
status, body, _ = req('/health')
assert status == 200
meta = json.loads(req('/.well-known/oauth-protected-resource')[1])
assert meta['resource'] == resource, meta
assert req('/mcp', b'{}', {'content-type': 'application/json'}, 'POST')[0] == 401

redirect = 'http://127.0.0.1/callback'
status, b, _ = req('/register', json.dumps({
    'client_name': 'hajimi-paw-smoke', 'redirect_uris': [redirect],
    'grant_types': ['authorization_code', 'refresh_token'], 'response_types': ['code'],
    'token_endpoint_auth_method': 'none'
}).encode(), {'content-type': 'application/json'}, 'POST')
assert status == 201, (status, b)
client = json.loads(b)['client_id']

verifier = base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip('=')
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
state = 'smoke'
q = urllib.parse.urlencode({
    'response_type': 'code', 'client_id': client, 'redirect_uri': redirect,
    'code_challenge': challenge, 'code_challenge_method': 'S256',
    'state': state, 'resource': resource
})
status, b, _ = req('/authorize?' + q)
assert status == 200, (status, b)

class Form(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.hidden = {}
    def handle_starttag(self, tag, attrs):
        if tag == 'input':
            d = dict(attrs)
            if d.get('type') == 'hidden':
                self.hidden[d['name']] = d.get('value', '')

f = Form()
f.feed(b.decode())
f.hidden['credential'] = password
status, b, h = req('/authorize', urllib.parse.urlencode(f.hidden).encode(), {'content-type': 'application/x-www-form-urlencoded'}, 'POST')
assert status in (302, 303), (status, b)
loc = h.get('Location') or h.get('location')
code = urllib.parse.parse_qs(urllib.parse.urlsplit(loc).query)['code'][0]
data = urllib.parse.urlencode({
    'grant_type': 'authorization_code', 'code': code, 'client_id': client,
    'redirect_uri': redirect, 'code_verifier': verifier, 'resource': resource
}).encode()
status, b, _ = req('/token', data, {'content-type': 'application/x-www-form-urlencoded'}, 'POST')
assert status == 200, (status, b)
token = json.loads(b)['access_token']
session = None

def mcp(msg):
    global session
    headers = {
        'content-type': 'application/json',
        'accept': 'application/json, text/event-stream',
        'authorization': 'Bearer ' + token,
        'mcp-protocol-version': '2025-03-26'
    }
    if session:
        headers['mcp-session-id'] = session
    status, b, h = req('/mcp', json.dumps(msg).encode(), headers, 'POST')
    assert status in (200, 202), (status, b)
    session = next((v for k, v in h.items() if k.lower() == 'mcp-session-id'), session)
    text = b.decode().strip()
    if not text:
        return {}
    if text.startswith('{'):
        return json.loads(text)
    line = next((x[6:] for x in text.splitlines() if x.startswith('data: ') and x[6:].strip()), text)
    return json.loads(line) if line else {}

mcp({'jsonrpc': '2.0', 'id': 0, 'method': 'initialize', 'params': {
    'protocolVersion': '2025-03-26', 'capabilities': {},
    'clientInfo': {'name': 'smoke', 'version': '1'}
}})
mcp({'jsonrpc': '2.0', 'method': 'notifications/initialized', 'params': {}})

listed = mcp({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list', 'params': {}})
assert 'result' in listed, listed
tools = listed['result']['tools']
names = {t['name'] for t in tools}
expected = {
    'shell_exec', 'job_start', 'job_output', 'job_kill', 'job_list',
    'file_read', 'file_write', 'file_edit', 'dir_list', 'system_info',
    'node_list', 'node_manage', 'sandbox_manage', 'node_transfer'
}
assert len(tools) == 14 and names == expected, (len(tools), names)

def call(i, name, args):
    return mcp({'jsonrpc': '2.0', 'id': i, 'method': 'tools/call', 'params': {'name': name, 'arguments': args}})

listed_nodes = call(2, 'node_list', {})
node_text = listed_nodes['result']['content'][0]['text']
node_data = json.loads(node_text)
assert any(n['target'] == 'local' and n['kind'] == 'local' for n in node_data['nodes']), node_data

shell = call(3, 'shell_exec', {'command': 'printf SMOKE_OK', 'cwd': work})
assert 'SMOKE_OK' in str(shell), shell
assert '"ok": true' in str(call(4, 'system_info', {}))

for i, cmd in enumerate(['systemctl stop sshd', 'sudo reboot'], 5):
    r = call(i, 'shell_exec', {'command': cmd, 'cwd': work})
    assert r.get('result', {}).get('isError') or 'blocked' in str(r).lower(), r

# Audit & persistence checks
audit_path = os.path.join(work, 'state', 'audit.log')
assert os.path.exists(audit_path), 'audit.log missing'
assert os.stat(audit_path).st_mode & 0o777 == 0o600
assert password.encode() not in open(audit_path, 'rb').read()
db_path = os.path.join(work, 'state', 'hajimi-paw.db')
assert os.path.exists(db_path), 'SQLite DB missing at hajimi-paw.db'
key_path = os.path.join(work, 'state', 'vault.key')
assert os.path.exists(key_path) and (os.stat(key_path).st_mode & 0o777) == 0o600
print('smoke OK: /health, embedded Web UI, Web auth + vault/node CRUD, OAuth DCR+PKCE+login+token, tools/list=14, node_list, shell_exec, safety, audit, SQLite DB')
PY
