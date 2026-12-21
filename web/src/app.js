(function () {
  'use strict';

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const esc = (value) => String(value ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));
  const I18N = window.HP_I18N;
  const t = (key, vars) => (I18N ? I18N.t(key, vars) : key);

  const state = {
    nodes: [],
    secrets: [],
    warden: null,
    settings: null,
    jobs: [],
    logs: [],
    activeTab: 'nodes',
    drawerNode: null,
    activity: false,
    waveEnabled: localStorage.getItem('hp.wave') !== 'off'
  };

  // ---------- API ----------
  async function api(path, opts = {}) {
    const headers = { ...(opts.headers || {}) };
    const init = { ...opts, headers, credentials: 'same-origin', cache: 'no-store' };
    if (init.body && typeof init.body !== 'string') {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(init.body);
    } else if (init.body && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }
    const res = await fetch(path, init);
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = { raw: text }; }
    if (res.status === 401 && path !== '/api/auth/login' && path !== '/api/auth/me') {
      showLogin();
      throw new Error(t('auth_required'));
    }
    if (!res.ok) {
      throw new Error((data && (data.error || data.message)) || `Request failed (${res.status})`);
    }
    return data;
  }

  function toast(message, kind = '') {
    const el = document.createElement('div');
    el.className = `toast ${kind}`;
    el.textContent = message;
    $('#toast-container').appendChild(el);
    setTimeout(() => {
      el.style.opacity = '0';
      el.style.transform = 'translateY(6px)';
      el.style.transition = 'all .2s ease';
      setTimeout(() => el.remove(), 220);
    }, 3600);
  }

  // ---------- Dynamic ASCII wave background ----------
  class WaveField {
    constructor(canvas) {
      this.canvas = canvas;
      this.ctx = canvas.getContext('2d');
      this.chars = '.:-+*#';
      this.cellW = 14;
      this.cellH = 18;
      this.t = 0;
      this.enabled = true;
      this.active = false;
      this.last = 0;
      this.reduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      this.resize();
      window.addEventListener('resize', () => this.resize());
      document.addEventListener('visibilitychange', () => {
        if (!document.hidden && this.enabled) this.drawOnce();
      });
    }
    resize() {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const w = window.innerWidth;
      const h = window.innerHeight;
      this.w = w;
      this.h = h;
      this.canvas.width = Math.floor(w * dpr);
      this.canvas.height = Math.floor(h * dpr);
      this.canvas.style.width = w + 'px';
      this.canvas.style.height = h + 'px';
      this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      this.ctx.font = '12px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';
      this.ctx.textBaseline = 'top';
      if (this.enabled) this.drawOnce();
    }
    setEnabled(on) {
      this.enabled = on;
      this.canvas.classList.toggle('disabled', !on);
      if (on) this.drawOnce();
    }
    setActive(on) { this.active = on; }
    frame(ts) {
      if (!this.enabled || document.hidden) {
        this.last = ts;
        requestAnimationFrame((t) => this.frame(t));
        return;
      }
      const interval = 1000 / (this.active ? 20 : 16);
      if (ts - this.last >= interval) {
        this.last = ts;
        this.t += 0.018 * (this.active ? 1.55 : 1);
        this.drawOnce();
      }
      requestAnimationFrame((t) => this.frame(t));
    }
    start() {
      if (this.reduced) { this.drawOnce(); return; }
      requestAnimationFrame((t) => this.frame(t));
    }
    drawOnce() {
      if (!this.enabled) {
        this.ctx.clearRect(0, 0, this.w, this.h);
        return;
      }
      const ctx = this.ctx;
      ctx.clearRect(0, 0, this.w, this.h);
      const cols = Math.ceil(this.w / this.cellW) + 1;
      const rows = Math.ceil(this.h / this.cellH) + 1;
      const t = this.t;
      const active = this.active;
      for (let row = 0; row < rows; row++) {
        for (let col = 0; col < cols; col++) {
          const wave =
            Math.sin(col * 0.17 + t * 0.62) +
            Math.cos(row * 0.24 - t * 0.4) +
            Math.sin((col + row) * 0.09 + t * 0.26);
          const v = (wave + 3) / 6; // 0..1
          if (v < 0.26) continue;
          const ch = this.chars[Math.min(this.chars.length - 1, Math.floor(v * this.chars.length))];
          const alpha = 0.025 + v * 0.085;
          ctx.fillStyle = active
            ? `rgba(52, 211, 153, ${alpha.toFixed(3)})`
            : `rgba(161, 161, 170, ${alpha.toFixed(3)})`;
          ctx.fillText(ch, col * this.cellW, row * this.cellH);
        }
      }
    }
  }

  let wave = null;

  function updateWaveLabel() {
    const label = $('#bg-toggle-label');
    if (label) label.textContent = state.waveEnabled ? t('wave_label') : t('static_label');
  }

  function setWaveEnabled(enabled) {
    state.waveEnabled = !!enabled;
    localStorage.setItem('hp.wave', enabled ? 'on' : 'off');
    if (wave) wave.setEnabled(enabled);
    const topBtn = $('#bg-toggle');
    if (topBtn) {
      topBtn.classList.toggle('active', enabled);
      updateWaveLabel();
    }
    const s = $('#settings-wave-toggle');
    if (s) s.checked = enabled;
  }

  function updateActivityFlag() {
    const running = state.jobs.some((j) => j.status === 'running');
    const recent = state.logs.some((l) => {
      const t = Date.parse(l.time || '');
      return Number.isFinite(t) && (Date.now() - t) < 30000;
    });
    state.activity = running || recent;
    if (wave) wave.setActive(state.activity);
  }

  // ---------- Auth ----------
  function showLogin() {
    $('#login-screen').classList.remove('hidden');
    $('#app').classList.add('hidden');
    closeDrawer();
    setTimeout(() => $('#login-password').focus(), 30);
  }

  function showApp() {
    $('#login-screen').classList.add('hidden');
    $('#app').classList.remove('hidden');
  }

  async function initAuth() {
    try {
      const me = await api('/api/auth/me');
      if (me && me.authenticated) {
        showApp();
        await loadAll();
      } else {
        showLogin();
      }
    } catch {
      showLogin();
    }
  }

  $('#login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const errorEl = $('#login-error');
    errorEl.textContent = '';
    const password = $('#login-password').value;
    try {
      await api('/api/auth/login', { method: 'POST', body: { password } });
      $('#login-password').value = '';
      showApp();
      await loadAll();
    } catch (err) {
      errorEl.textContent = err.message || t('sign_in_failed');
    }
  });

  $('#logout-btn').addEventListener('click', async () => {
    try { await api('/api/auth/logout', { method: 'POST' }); } catch { /* ignore */ }
    showLogin();
  });

  // ---------- Tabs ----------
  function switchTab(tab) {
    state.activeTab = tab;
    $$('.tab').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
    $$('.panel').forEach((p) => p.classList.toggle('active', p.id === `tab-${tab}`));
    if (tab === 'activity') loadActivity();
    if (tab === 'settings') loadSettings();
  }
  $$('.tab').forEach((btn) => btn.addEventListener('click', () => switchTab(btn.dataset.tab)));

  // ---------- Nodes ----------
  async function loadNodes() {
    const data = await api('/api/nodes');
    state.nodes = data.nodes || [];
    renderNodes();
  }

  function statusClass(status) {
    const s = String(status || 'unknown').toLowerCase();
    if (['online', 'suspended', 'paused', 'offline', 'error', 'unknown', 'starting'].includes(s)) return s;
    return 'unknown';
  }

  function renderNodes() {
    const grid = $('#nodes-grid');
    const summary = $('#nodes-summary');
    const counts = { total: state.nodes.length, online: 0, paused: 0, other: 0 };
    state.nodes.forEach((n) => {
      if (n.status === 'online') counts.online++;
      else if (n.status === 'paused' || n.status === 'offline') counts.paused++;
      else counts.other++;
    });
    summary.innerHTML = `
      <span class="summary-pill"><span class="dot online"></span>${esc(t('online_count', { n: counts.online }))}</span>
      <span class="summary-pill"><span class="dot paused"></span>${esc(t('paused_count', { n: counts.paused }))}</span>
      <span class="summary-pill"><span class="dot suspended"></span>${esc(t('other_count', { n: counts.other }))}</span>
      <span class="summary-pill">${esc(t('total_count', { n: counts.total }))}</span>`;

    if (!state.nodes.length) {
      grid.innerHTML = `<div class="empty-state">${esc(t('nodes_empty'))}</div>`;
      return;
    }

    grid.innerHTML = '';
    state.nodes.forEach((node) => {
      const card = document.createElement('div');
      card.className = 'node-card glass';
      const tags = (node.tags || []).map((t) => `<span class="tag">${esc(t)}</span>`).join('');
      const profile = node.safety_profile || 'guarded';
      const canToggle = node.kind !== 'local';
      card.innerHTML = `
        <div class="node-top">
          <div>
            <div class="node-target">${esc(node.target)}</div>
            <span class="node-kind">${esc(node.kind)}</span>
          </div>
          <span class="status"><span class="dot ${statusClass(node.status)}"></span>${esc(node.status)}</span>
        </div>
        <div class="node-desc">${esc(node.description || t('no_description'))}</div>
        <div class="node-meta">
          <span class="badge ${esc(profile)}">${esc(profile)}</span>
          ${tags}
        </div>
        <div class="node-card-footer">
          <span class="muted small mono">${esc(node.target)}</span>
          <button class="btn small node-toggle" ${canToggle ? '' : `disabled title="${esc(t('local_node_title'))}"`}>
            ${esc(node.enabled ? t('pause') : t('enable'))}
          </button>
        </div>`;
      card.addEventListener('click', (ev) => {
        if (ev.target.closest('.node-toggle')) return;
        openNodeDrawer(node);
      });
      const toggle = card.querySelector('.node-toggle');
      if (canToggle) {
        toggle.addEventListener('click', async (ev) => {
          ev.stopPropagation();
          try {
            await api(`/api/nodes/${encodeURIComponent(node.target)}`, {
              method: 'PATCH', body: { enabled: !node.enabled }
            });
            toast(t(node.enabled ? 'toast_node_paused' : 'toast_node_enabled', { target: node.target }), 'ok');
            await loadNodes();
          } catch (err) { toast(err.message, 'err'); }
        });
      }
      grid.appendChild(card);
    });
  }

  function secretOptionsHtml(filterKinds) {
    return state.secrets
      .filter((s) => !filterKinds || filterKinds.includes(s.kind))
      .map((s) => `<option value="${esc(s.name)}"></option>`)
      .join('');
  }

  function closeDrawer() {
    $('#drawer').classList.remove('open');
    $('#drawer').setAttribute('aria-hidden', 'true');
    $('#drawer-backdrop').classList.remove('open');
    state.drawerNode = null;
  }

  function openDrawer(eyebrow, title, html) {
    $('#drawer-eyebrow').textContent = eyebrow;
    $('#drawer-title').textContent = title;
    $('#drawer-body').innerHTML = html;
    $('#drawer').classList.add('open');
    $('#drawer').setAttribute('aria-hidden', 'false');
    $('#drawer-backdrop').classList.add('open');
  }

  $('#drawer-close').addEventListener('click', closeDrawer);
  $('#drawer-backdrop').addEventListener('click', closeDrawer);
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeDrawer(); });

  function openNodeDrawer(node) {
    state.drawerNode = node;
    const isLocal = node.kind === 'local';
    const isSsh = node.kind === 'ssh';
    const isIb = node.kind === 'instabox';
    const cfg = node.config || {};
    const profile = node.safety_profile || 'guarded';
    const profileOptions = ['guarded', 'full', 'readonly']
      .map((p) => `<option value="${p}" ${p === profile ? 'selected' : ''}>${p}</option>`).join('');
    const sshSection = isSsh ? `
      <div class="drawer-section">
        <h4>${esc(t('ssh_connection'))}</h4>
        <div class="info-grid">
          <label>${esc(t('field_host'))}<input id="dr-host" type="text" value="${esc(cfg.host || '')}" /></label>
          <label>${esc(t('field_port'))}<input id="dr-port" type="number" value="${esc(cfg.port || 22)}" /></label>
          <label>${esc(t('field_user'))}<input id="dr-user" type="text" value="${esc(cfg.user || 'root')}" /></label>
          <label>${esc(t('field_secret_name'))}<input id="dr-secret-name" list="dr-secret-list" type="text" value="${esc(cfg.secret_name || '')}" /></label>
        </div>
        <datalist id="dr-secret-list">${secretOptionsHtml(null)}</datalist>
        <label>${esc(t('field_proxy_jump'))}<input id="dr-proxy-jump" type="text" placeholder="${esc(t('proxy_jump_placeholder'))}" value="${esc(cfg.proxy_jump || '')}" /></label>
        <label>${esc(t('field_default_cwd'))}<input id="dr-default-cwd" type="text" placeholder="/root" value="${esc(cfg.default_cwd || '')}" /></label>
      </div>` : '';
    const ibSection = isIb ? `
      <div class="drawer-section">
        <h4>${esc(t('instabox_sandbox'))}</h4>
        <div class="info-grid">
          <div><span class="kv-label">${esc(t('machine_id'))}</span><div class="mono small">${esc(cfg.machine_id || '—')}</div></div>
          <div><span class="kv-label">${esc(t('machine_name'))}</span><div class="mono small">${esc(cfg.machine_name || '—')}</div></div>
          <div><span class="kv-label">${esc(t('token_secret'))}</span><div class="mono small">${esc(cfg.secret_name || cfg.token_name || '—')}</div></div>
          <div><span class="kv-label">${esc(t('raw_status'))}</span><div class="mono small">${esc(cfg.raw_status || node.last_status || '—')}</div></div>
        </div>
        <div class="drawer-actions">
          <button class="btn small ib-action" data-action="wake">${esc(t('action_wake'))}</button>
          <button class="btn small ib-action" data-action="start">${esc(t('action_start'))}</button>
          <button class="btn small ib-action" data-action="stop">${esc(t('action_stop'))}</button>
          <button class="btn small ib-action" data-action="suspend">${esc(t('action_suspend'))}</button>
          <button class="btn small ib-action" data-action="snapshot">${esc(t('action_snapshot'))}</button>
          <button class="btn small ib-action" data-action="fork">${esc(t('action_fork'))}</button>
          <button class="btn small danger ib-action" data-action="delete">${esc(t('action_delete_sandbox'))}</button>
        </div>
      </div>` : '';
    const html = `
      <div class="drawer-section">
        <h4>${esc(t('overview'))}</h4>
        <div class="info-grid">
          <div><span class="kv-label">${esc(t('field_kind'))}</span><div class="mono small">${esc(node.kind)}</div></div>
          <div><span class="kv-label">${esc(t('field_status'))}</span><div><span class="status"><span class="dot ${statusClass(node.status)}"></span>${esc(node.status)}</span></div></div>
          <div><span class="kv-label">${esc(t('field_last_status'))}</span><div class="mono small">${esc(node.last_status || '—')}</div></div>
          <div><span class="kv-label">${esc(t('field_target'))}</span><div class="mono small">${esc(node.target)}</div></div>
        </div>
        <div class="drawer-actions">
          <button id="dr-test" class="btn small">${esc(t('test_connection'))}</button>
        </div>
      </div>
      ${sshSection}
      ${ibSection}
      <div class="drawer-section">
        <h4>${esc(t('profile_metadata'))}</h4>
        <label>${esc(t('field_description'))}<input id="dr-description" type="text" value="${esc(node.description || '')}" /></label>
        <label>${esc(t('field_tags'))}<input id="dr-tags" type="text" value="${esc((node.tags || []).join(', '))}" /></label>
        <div class="info-grid">
          <label>${esc(t('field_safety_profile'))}<select id="dr-safety">${profileOptions}</select></label>
          <label class="check-row" style="align-self:end;padding-bottom:8px">
            <input id="dr-enabled" type="checkbox" ${node.enabled ? 'checked' : ''} ${isLocal ? 'disabled' : ''} />
            <span>${esc(t('enabled'))}</span>
          </label>
        </div>
        <label>${esc(t('field_allowed_paths'))}
          <textarea id="dr-allowed-paths" placeholder="/srv/app&#10;/var/log">${esc((node.allowed_paths || []).join('\n'))}</textarea>
        </label>
        <div class="drawer-actions">
          <button id="dr-save" class="btn primary">${esc(t('save_changes'))}</button>
        </div>
      </div>
      ${isLocal ? '' : `<div class="drawer-actions"><button id="dr-delete" class="btn danger">${esc(t('delete_node'))}</button></div>`}`;
    openDrawer(t('node_kind_eyebrow', { kind: node.kind }), node.target, html);

    $('#dr-test').addEventListener('click', async () => {
      try {
        toast(t('testing_target', { target: node.target }));
        const res = await api(`/api/nodes/${encodeURIComponent(node.target)}/test`, { method: 'POST' });
        if (res.ok) toast(`${node.target}: ${res.message || t('connected')}`, 'ok');
        else toast(`${node.target}: ${res.error || t('connection_failed')}`, 'err');
        await loadNodes();
      } catch (err) { toast(err.message, 'err'); }
    });

    $$('.ib-action').forEach((btn) => btn.addEventListener('click', async () => {
      const action = btn.dataset.action;
      if (action === 'delete' && !confirm(t('confirm_delete_sandbox', { target: node.target }))) return;
      const body = { action };
      if (action === 'snapshot') {
        const name = prompt(t('prompt_snapshot_name'));
        if (name && name.trim()) body.snapshot_name = name.trim();
      }
      if (action === 'fork') {
        const name = prompt(t('prompt_fork_name'));
        if (name && name.trim()) body.name = name.trim();
      }
      try {
        toast(`${action} ${node.target}…`);
        await api(`/api/nodes/${encodeURIComponent(node.target)}/action`, { method: 'POST', body });
        toast(t('toast_action_requested', { action }), 'ok');
        await loadNodes();
        const refreshed = state.nodes.find((n) => n.target === node.target);
        if (refreshed) openNodeDrawer(refreshed);
        else closeDrawer();
      } catch (err) { toast(err.message, 'err'); }
    }));

    $('#dr-save').addEventListener('click', async () => {
      const payload = {
        description: $('#dr-description').value,
        tags: $('#dr-tags').value.split(',').map((s) => s.trim()).filter(Boolean),
        safety_profile: $('#dr-safety').value,
        allowed_paths: $('#dr-allowed-paths').value.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean)
      };
      if (!isLocal) payload.enabled = $('#dr-enabled').checked;
      if (isSsh) {
        payload.host = $('#dr-host').value.trim();
        const portVal = $('#dr-port').value.trim();
        if (portVal) payload.port = Number(portVal);
        payload.user = $('#dr-user').value.trim();
        payload.secret_name = $('#dr-secret-name').value.trim();
        payload.proxy_jump = $('#dr-proxy-jump').value.trim();
        payload.default_cwd = $('#dr-default-cwd').value.trim();
      }
      try {
        await api(`/api/nodes/${encodeURIComponent(node.target)}`, { method: 'PATCH', body: payload });
        toast(t('node_updated'), 'ok');
        await loadNodes();
        const refreshed = state.nodes.find((n) => n.target === node.target);
        if (refreshed) openNodeDrawer(refreshed);
      } catch (err) { toast(err.message, 'err'); }
    });

    const del = $('#dr-delete');
    if (del) {
      del.addEventListener('click', async () => {
        if (!confirm(t('confirm_delete_node', { target: node.target }))) return;
        try {
          await api(`/api/nodes/${encodeURIComponent(node.target)}`, { method: 'DELETE' });
          toast(t('node_removed'), 'ok');
          closeDrawer();
          await loadNodes();
        } catch (err) { toast(err.message, 'err'); }
      });
    }
  }

  function openAddNodeDrawer() {
    const html = `
      <form id="add-node-form" class="stack">
        <div class="drawer-section">
          <h4>${esc(t('ssh_node'))}</h4>
          <label>${esc(t('field_target_optional'))}
            <input id="an-target" type="text" placeholder="vps-1" />
          </label>
          <div class="info-grid">
            <label>${esc(t('field_host_required'))}<input id="an-host" type="text" placeholder="203.0.113.5" required /></label>
            <label>${esc(t('field_port'))}<input id="an-port" type="number" value="22" /></label>
            <label>${esc(t('field_user'))}<input id="an-user" type="text" value="root" /></label>
            <label>${esc(t('field_secret_name_required'))}
              <input id="an-secret" list="an-secret-list" type="text" placeholder="vps-key" required />
            </label>
          </div>
          <datalist id="an-secret-list">${secretOptionsHtml(['ssh_key', 'ssh_password', 'generic'])}</datalist>
          <label>${esc(t('field_proxy_jump_optional'))}<input id="an-proxy" type="text" placeholder="user@bastion:22" /></label>
          <label>${esc(t('field_default_cwd_optional'))}<input id="an-cwd" type="text" placeholder="/root" /></label>
        </div>
        <div class="drawer-section">
          <h4>${esc(t('profile_metadata'))}</h4>
          <label>${esc(t('field_description'))}<input id="an-desc" type="text" placeholder="Production VPS" /></label>
          <label>${esc(t('field_tags'))}<input id="an-tags" type="text" placeholder="prod, web" /></label>
          <div class="info-grid">
            <label>${esc(t('field_safety_profile'))}
              <select id="an-safety">
                <option value="guarded">guarded</option>
                <option value="readonly">readonly</option>
                <option value="full">full</option>
              </select>
            </label>
            <label class="check-row" style="align-self:end;padding-bottom:8px">
              <input id="an-enabled" type="checkbox" checked /><span>${esc(t('enabled'))}</span>
            </label>
          </div>
          <label>${esc(t('field_allowed_paths_short'))}
            <textarea id="an-paths" placeholder="/srv/app&#10;/var/log"></textarea>
          </label>
          <p class="muted small">${esc(t('add_node_note'))}</p>
        </div>
        <div class="drawer-actions">
          <button type="submit" class="btn primary">${esc(t('add_ssh_node'))}</button>
          <button type="button" id="an-cancel" class="btn ghost">${esc(t('cancel'))}</button>
        </div>
      </form>`;
    openDrawer(t('eyebrow_new_node'), t('add_node'), html);
    $('#an-cancel').addEventListener('click', closeDrawer);
    $('#add-node-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const payload = {
        kind: 'ssh',
        target: $('#an-target').value.trim() || undefined,
        host: $('#an-host').value.trim(),
        port: Number($('#an-port').value) || 22,
        user: $('#an-user').value.trim() || 'root',
        secret_name: $('#an-secret').value.trim(),
        proxy_jump: $('#an-proxy').value.trim() || undefined,
        default_cwd: $('#an-cwd').value.trim() || undefined,
        description: $('#an-desc').value.trim(),
        tags: $('#an-tags').value.split(',').map((s) => s.trim()).filter(Boolean),
        safety_profile: $('#an-safety').value,
        allowed_paths: $('#an-paths').value.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean),
        enabled: $('#an-enabled').checked
      };
      try {
        await api('/api/nodes', { method: 'POST', body: payload });
        toast(t('toast_ssh_node_added'), 'ok');
        closeDrawer();
        await loadNodes();
      } catch (err) { toast(err.message, 'err'); }
    });
  }

  $('#add-node-btn').addEventListener('click', openAddNodeDrawer);

  // ---------- Vault ----------
  async function loadVault() {
    const data = await api('/api/vault');
    state.secrets = data.secrets || [];
    state.warden = data.warden || null;
    renderSecrets();
    renderWarden();
    if (state.settings) renderSettings();
  }

  function renderSecrets() {
    const list = $('#secrets-list');
    if (!state.secrets.length) {
      list.innerHTML = `<div class="empty-state glass" style="padding:28px;grid-column:1/-1">${esc(t('secrets_empty'))}</div>`;
      return;
    }
    list.innerHTML = '';
    state.secrets.forEach((secret) => {
      const card = document.createElement('div');
      card.className = 'secret-card glass';
      const sync = secret.sync_status === 'synced'
        ? `<span class="badge synced">${esc(t('synced'))}</span>`
        : `<span class="badge local">${esc(t('local'))}</span>`;
      card.innerHTML = `
        <div class="secret-top">
          <div>
            <div class="secret-name">${esc(secret.name)}</div>
            <span class="node-kind">${esc(secret.kind)}</span>
          </div>
          ${sync}
        </div>
        <div class="secret-preview">${esc(secret.masked_preview || '••••••••')}</div>
        <div class="secret-foot">
          <span class="muted small mono">${esc((secret.updated_at || '').slice(0, 19).replace('T', ' ') || '—')}</span>
          <button class="btn small danger secret-delete">${esc(t('delete'))}</button>
        </div>`;
      card.querySelector('.secret-delete').addEventListener('click', async () => {
        if (!confirm(t('confirm_delete_secret', { name: secret.name }))) return;
        try {
          await api(`/api/vault/${encodeURIComponent(secret.id)}`, { method: 'DELETE' });
          toast(t('toast_secret_deleted'), 'ok');
          await loadVault();
        } catch (err) { toast(err.message, 'err'); }
      });
      list.appendChild(card);
    });
  }

  function renderWarden() {
    const w = state.warden || { enabled: false, auth_mode: 'client_credentials' };
    const badge = $('#warden-badge');
    badge.textContent = w.enabled ? t('status_enabled') : t('status_disabled');
    badge.className = `badge ${w.enabled ? 'synced' : ''}`;
    $('#warden-enabled').checked = !!w.enabled;
    $('#warden-url').value = w.server_url || '';
    $('#warden-auth-mode').value = w.auth_mode || 'client_credentials';
    $('#warden-client-id').value = w.client_id || '';
    $('#warden-email').value = w.email || '';
    $('#warden-collection').value = w.collection_id || '';
    $('#warden-folder').value = w.folder_name || '';
    $('#warden-secret').value = '';
    $('#warden-secret').placeholder = w.has_secret
      ? t('warden_secret_saved_placeholder')
      : t('warden_secret_enter_placeholder');
  }

  function openAddSecretDrawer() {
    const html = `
      <form id="add-secret-form" class="stack">
        <div class="drawer-section">
          <h4>${esc(t('new_secret'))}</h4>
          <label>${esc(t('field_secret_name'))} *<input id="as-name" type="text" placeholder="vps-prod-key" required /></label>
          <label>${esc(t('field_kind'))}
            <select id="as-kind">
              <option value="ssh_key">${esc(t('kind_ssh_key'))}</option>
              <option value="ssh_password">${esc(t('kind_ssh_password'))}</option>
              <option value="instabox_token">${esc(t('kind_instabox_token'))}</option>
              <option value="generic">${esc(t('kind_generic'))}</option>
            </select>
          </label>
          <label>${esc(t('secret_value'))}
            <textarea id="as-value" placeholder="${esc(t('secret_value_placeholder'))}" required></textarea>
          </label>
          <p class="muted small">${esc(t('secret_note'))}</p>
        </div>
        <div class="drawer-actions">
          <button type="submit" class="btn primary">${esc(t('save_secret'))}</button>
          <button type="button" id="as-cancel" class="btn ghost">${esc(t('cancel'))}</button>
        </div>
      </form>`;
    openDrawer(t('drawer_eyebrow_vault'), t('add_secret'), html);
    $('#as-cancel').addEventListener('click', closeDrawer);
    $('#add-secret-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('/api/vault', {
          method: 'POST',
          body: {
            name: $('#as-name').value.trim(),
            kind: $('#as-kind').value,
            secret: $('#as-value').value
          }
        });
        toast(t('toast_secret_saved'), 'ok');
        closeDrawer();
        await loadVault();
      } catch (err) { toast(err.message, 'err'); }
    });
  }

  $('#add-secret-btn').addEventListener('click', openAddSecretDrawer);

  $('#warden-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const mode = $('#warden-auth-mode').value;
    const payload = {
      enabled: $('#warden-enabled').checked,
      server_url: $('#warden-url').value.trim(),
      auth_mode: mode,
      client_id: $('#warden-client-id').value.trim(),
      email: $('#warden-email').value.trim(),
      collection_id: $('#warden-collection').value.trim(),
      folder_name: $('#warden-folder').value.trim()
    };
    const secretVal = $('#warden-secret').value;
    if (secretVal) {
      if (mode === 'password') payload.password = secretVal;
      else payload.client_secret = secretVal;
    }
    try {
      const res = await api('/api/vault/warden/config', { method: 'POST', body: payload });
      state.warden = res.config;
      renderWarden();
      toast(t('toast_warden_saved'), 'ok');
    } catch (err) { toast(err.message, 'err'); }
  });

  $('#warden-sync-btn').addEventListener('click', async () => {
    const reportEl = $('#warden-report');
    reportEl.textContent = t('syncing');
    try {
      const res = await api('/api/vault/warden/sync', { method: 'POST' });
      const r = res.report || {};
      reportEl.textContent = `${t('report_pulled')}: ${r.pulled ?? 0} · ${t('report_pushed')}: ${r.pushed ?? 0} · ${t('report_skipped')}: ${r.skipped ?? 0}` +
        ((r.errors && r.errors.length) ? `\n${t('report_errors')}:\n${r.errors.join('\n')}` : '') +
        ((r.warnings && r.warnings.length) ? `\n${t('report_warnings')}:\n${r.warnings.join('\n')}` : '');
      toast(res.ok ? t('toast_sync_complete') : t('toast_sync_errors'), res.ok ? 'ok' : 'err');
      await loadVault();
    } catch (err) {
      reportEl.textContent = err.message;
      toast(err.message, 'err');
    }
  });

  // ---------- Activity ----------
  function auditFilterParams() {
    const params = new URLSearchParams();
    const target = $('#filter-target').value.trim();
    const tool = $('#filter-tool').value.trim();
    if (target) params.set('target', target);
    if (tool) params.set('tool', tool);
    params.set('limit', '200');
    return params;
  }

  async function loadActivity() {
    try {
      const params = auditFilterParams();
      const [jobsData, auditData] = await Promise.all([
        api('/api/jobs'),
        api(`/api/audit?${params.toString()}`)
      ]);
      state.jobs = jobsData.jobs || [];
      state.logs = auditData.logs || [];
      renderJobs();
      renderAudit();
      updateActivityFlag();
    } catch (err) { toast(err.message, 'err'); }
  }

  async function refreshJobsQuiet() {
    try {
      const data = await api('/api/jobs');
      state.jobs = data.jobs || [];
      if (state.activeTab === 'activity') renderJobs();
      updateActivityFlag();
    } catch { /* ignore transient errors */ }
  }

  function renderJobs() {
    const body = $('#jobs-body');
    const jobs = [...state.jobs].sort((a, b) => {
      const ar = a.status === 'running' ? 0 : 1;
      const br = b.status === 'running' ? 0 : 1;
      return ar - br;
    });
    $('#jobs-count').textContent = String(jobs.length);
    if (!jobs.length) {
      body.innerHTML = `<tr><td colspan="6"><div class="empty-state">${esc(t('jobs_empty'))}</div></td></tr>`;
      return;
    }
    body.innerHTML = '';
    jobs.forEach((job) => {
      const tr = document.createElement('tr');
      const status = job.status || 'unknown';
      tr.innerHTML = `
        <td class="mono">${esc(job.id || job.job_id || '—')}</td>
        <td class="target">${esc(job.target || 'local')}</td>
        <td class="cmd" title="${esc(job.command || '')}">${esc(job.command || '—')}</td>
        <td><span class="status"><span class="dot ${esc(status)}"></span>${esc(status)}</span></td>
        <td class="mono">${job.exit_code ?? '—'}</td>
        <td>${status === 'running' ? `<button class="btn small danger kill-job">${esc(t('kill_job_btn'))}</button>` : ''}</td>`;
      const kill = tr.querySelector('.kill-job');
      if (kill) {
        kill.addEventListener('click', async () => {
          kill.disabled = true;
          try {
            await api(`/api/jobs/${encodeURIComponent(job.id || job.job_id)}/kill`, {
              method: 'POST', body: { target: job.target || 'local' }
            });
            toast(t('toast_job_killed'), 'ok');
            await loadActivity();
          } catch (err) {
            kill.disabled = false;
            toast(err.message, 'err');
          }
        });
      }
      body.appendChild(tr);
    });
  }

  function renderAudit() {
    const list = $('#audit-list');
    if (!state.logs.length) {
      list.innerHTML = `<div class="empty-state">${esc(t('audit_empty'))}</div>`;
      return;
    }
    list.innerHTML = '';
    state.logs.forEach((log) => {
      const item = document.createElement('div');
      item.className = 'timeline-item';
      const time = (log.time || '').replace('T', ' ').slice(0, 19);
      const summary = JSON.stringify(log.summary ?? {}, null, 2);
      const result = JSON.stringify(log.result ?? {}, null, 2);
      let summaryLine = '';
      if (log.summary && typeof log.summary === 'object') {
        const cmd = log.summary.command || log.summary.path || log.summary.action || log.summary.job_id;
        if (cmd) summaryLine = String(cmd);
      }
      const failed = log.result && log.result.ok === false;
      item.innerHTML = `
        <div class="timeline-time">${esc(time || '—')}</div>
        <div>
          <div class="timeline-head">
            <span class="tool-chip">${esc(log.tool || t('unknown'))}</span>
            ${log.target ? `<span class="tag">${esc(log.target)}</span>` : ''}
            <span class="badge">${esc(log.caller_subject || t('unknown'))}</span>
            <span class="badge">${esc(log.duration_ms ?? 0)} ms</span>
            ${failed ? `<span class="badge" style="color:#fda4af;border-color:rgba(244,63,94,.4)">${esc(t('error_label'))}</span>` : ''}
          </div>
          ${summaryLine ? `<div class="mono small muted" style="margin-bottom:5px">${esc(summaryLine)}</div>` : ''}
          <details class="timeline-details">
            <summary>${esc(t('summary_result'))}</summary>
            <pre>${esc(summary + '\n' + result)}</pre>
          </details>
        </div>`;
      list.appendChild(item);
    });
  }

  $('#activity-refresh').addEventListener('click', loadActivity);
  $('#filter-apply').addEventListener('click', loadActivity);
  $('#filter-clear').addEventListener('click', () => {
    $('#filter-target').value = '';
    $('#filter-tool').value = '';
    loadActivity();
  });

  // ---------- Settings ----------
  async function loadSettings() {
    try {
      const data = await api('/api/settings');
      state.settings = data;
      if (data.vault_warden) state.warden = data.vault_warden;
      renderSettings();
    } catch (err) { toast(err.message, 'err'); }
  }

  function kvRow(label, value, copyable = true) {
    return `
      <div class="kv-row">
        <span class="kv-label">${esc(label)}</span>
        <div class="kv-value-row">
          <div class="kv-value">${esc(value)}</div>
          ${copyable ? `<button class="btn small copy-btn" data-copy="${esc(value)}">${esc(t('copy'))}</button>` : ''}
        </div>
      </div>`;
  }

  function renderSettings() {
    const s = state.settings;
    if (!s) return;
    const oauth = s.oauth || {};
    $('#settings-mcp').innerHTML = [
      kvRow(t('mcp_endpoint_url'), s.mcp_url || ''),
      kvRow(t('oauth_issuer'), oauth.issuer || s.public_url || ''),
      kvRow(t('oauth_resource'), oauth.resource || s.mcp_url || ''),
      kvRow(t('scopes'), (oauth.scopes || []).join(', '), false),
      kvRow(t('protected_resource_metadata'), oauth.protected_resource_metadata || '', true)
    ].join('');
    $('#settings-health').innerHTML = [
      kvRow(t('service'), `${s.name || 'hajimi-paw'} v${s.version || '2.0.0'}`, false),
      kvRow(t('health'), (s.health && s.health.ok) ? t('healthy') : t('unknown'), false),
      kvRow(t('state_directory'), s.state_dir || '', false),
      kvRow(t('instabox_api_base'), s.instabox_api_base || '', false),
      kvRow(t('vaultwarden_sync'), (s.vault_warden && s.vault_warden.enabled) ? t('status_enabled') : t('status_disabled'), false)
    ].join('');
    $$('.copy-btn', $('#tab-settings')).forEach((btn) => {
      btn.addEventListener('click', async () => {
        const text = btn.dataset.copy || '';
        try {
          await navigator.clipboard.writeText(text);
          toast(t('copied'), 'ok');
        } catch {
          const ta = document.createElement('textarea');
          ta.value = text; document.body.appendChild(ta); ta.select();
          try { document.execCommand('copy'); toast(t('copied'), 'ok'); }
          catch { toast(t('copy_failed'), 'err'); }
          ta.remove();
        }
      });
    });
    $('#settings-wave-toggle').checked = state.waveEnabled;
  }

  $('#settings-refresh').addEventListener('click', loadSettings);
  $('#settings-wave-toggle').addEventListener('change', (e) => setWaveEnabled(e.target.checked));
  $('#bg-toggle').addEventListener('click', () => setWaveEnabled(!state.waveEnabled));

  // ---------- Load & polling ----------
  async function loadAll() {
    const results = await Promise.allSettled([loadNodes(), loadVault(), loadSettings(), refreshJobsQuiet()]);
    results.forEach((r) => { if (r.status === 'rejected') toast(r.reason.message || String(r.reason), 'err'); });
    if (state.activeTab === 'activity') await loadActivity();
  }

  setInterval(() => {
    if (document.hidden || !state.settings) return;
    if (state.activeTab === 'activity') loadActivity();
    else refreshJobsQuiet();
  }, 5000);

  // ---------- Language ----------
  function refreshLanguageViews() {
    updateWaveLabel();
    renderNodes();
    renderSecrets();
    renderWarden();
    renderJobs();
    renderAudit();
    renderSettings();
  }

  function bindLanguage() {
    if (!I18N) return;
    I18N.applyDom();
    $$('[data-lang-toggle]').forEach((btn) => {
      btn.addEventListener('click', () => I18N.toggleLang());
    });
    window.addEventListener('hp:langchange', () => {
      I18N.applyDom();
      refreshLanguageViews();
    });
  }

  // ---------- Boot ----------
  function boot() {
    bindLanguage();
    wave = new WaveField($('#wave-canvas'));
    setWaveEnabled(state.waveEnabled);
    wave.start();
    initAuth();
  }
  boot();
})();
