/* PC Pulse Guard — Pure Vanilla JS Dashboard Client
 * Zero external libraries, zero CDN calls, strict token auth header on every /api call.
 */
(() => {
  'use strict';

  // --- Session Token Bootstrap (from #t=<token>, stored only in sessionStorage) ---
  let authToken = '';
  let initialView = 'overview';
  let initialAction = '';

  (function parseHash() {
    const raw = (window.location.hash || '').replace(/^#/, '');
    if (raw) {
      const params = new URLSearchParams(raw);
      if (params.get('t')) {
        authToken = params.get('t');
        try { sessionStorage.setItem('pcpg_token', authToken); } catch {}
      }
      if (params.get('view')) initialView = params.get('view');
      if (params.get('action')) initialAction = params.get('action');
      // Strip secret token from address bar immediately
      if (params.has('t')) {
        try { history.replaceState(null, '', window.location.pathname + window.location.search); } catch {}
      }
    }
    if (!authToken) {
      try { authToken = sessionStorage.getItem('pcpg_token') || ''; } catch {}
    }
  })();

  // --- App State ---
  const state = {
    view: initialView,
    overview: null,
    radar: null,
    radarFilter: 'all',
    radarSortKey: 'state',
    radarSortDir: 1,
    firewall: null,
    fwBucket: 'ecosystem',
    signals: null,
    rules: null,
    cleanerScan: null,
    selectedCleanIds: new Set(),
    unlockedHighIds: new Set(),
    quarantine: null,
    selectedQIds: new Set(),
    events: [],
    logFilter: 'ALL',
    logPaused: false,
    logClearedAfter: '',
    pollTimer: null,
    countdownTimer: null,
    confirmCallback: null,
  };

  // --- DOM Helpers ---
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');

  function fmtBytes(b) {
    const n = Number(b) || 0;
    if (n < 1024) return `${n} B`;
    const u = ['KB', 'MB', 'GB', 'TB'];
    let v = n / 1024, i = 0;
    while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
    return `${v.toFixed(1)} ${u[i]}`;
  }
  function fmtBps(b) { return `${fmtBytes(b)}/s`; }
  function fmtTime(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleTimeString([], { hour12: false });
  }
  function fmtDateTime(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return `${d.toLocaleDateString()} ${d.toLocaleTimeString([], { hour12: false })}`;
  }
  function fmtDuration(sec) {
    const s = Math.max(0, Math.floor(sec));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const r = s % 60;
    if (h > 0) return `${h}h ${String(m).padStart(2, '0')}m ${String(r).padStart(2, '0')}s`;
    return `${String(m).padStart(2, '0')}m ${String(r).padStart(2, '0')}s`;
  }

  function toast(msg, kind = 'ok') {
    const stack = $('toast-stack');
    const el = document.createElement('div');
    el.className = `toast ${kind}`;
    el.textContent = msg;
    stack.appendChild(el);
    setTimeout(() => { el.remove(); }, 4200);
  }

  // --- API Wrapper ---
  async function api(method, path, body = undefined) {
    const opts = {
      method,
      headers: { 'X-PCPG-Token': authToken },
    };
    if (body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const resp = await fetch(path, opts);
    if (resp.status === 401) {
      toast('Unauthorized session token. Re-open dashboard from the tray icon.', 'err');
      throw new Error('Unauthorized');
    }
    const ct = resp.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await resp.json() : await resp.text();
    if (!resp.ok) {
      const msg = (data && data.error) ? data.error : `Request failed (${resp.status})`;
      throw new Error(msg);
    }
    return data;
  }

  async function downloadWithAuth(path, filename) {
    const resp = await fetch(path, { headers: { 'X-PCPG-Token': authToken } });
    if (!resp.ok) { toast('Export failed', 'err'); return; }
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    toast(`Exported ${filename}`, 'ok');
  }

  // --- Modal Helpers ---
  function openModal(id) { $(id).hidden = false; }
  function closeModal(id) { $(id).hidden = true; }
  function confirmAction(title, htmlBody, okLabel, cb) {
    $('confirm-title').textContent = title;
    $('confirm-body').innerHTML = htmlBody;
    $('confirm-ok-btn').textContent = okLabel || 'Confirm';
    state.confirmCallback = cb;
    openModal('modal-confirm');
  }

  // --- Navigation ---
  const viewTitles = {
    overview: 'Overview',
    radar: 'Live Connection Radar',
    firewall: 'Firewall, Ports & Ecosystem',
    signals: 'Attack Signals & Drop Feed',
    cleaner: 'Smart Cleaner & Quarantine',
    settings: 'Settings',
  };

  function switchView(name) {
    if (!viewTitles[name]) name = 'overview';
    state.view = name;
    document.querySelectorAll('.nav-item').forEach((b) => b.classList.toggle('active', b.dataset.view === name));
    document.querySelectorAll('[data-view-panel]').forEach((p) => p.classList.toggle('active', p.dataset.viewPanel === name));
    $('view-title').textContent = viewTitles[name];
    if (name === 'radar') loadRadar();
    if (name === 'firewall') loadFirewall();
    if (name === 'signals') loadSignals();
    if (name === 'cleaner') { loadCleanerLast(); loadQuarantine(); }
    if (name === 'settings') populateSettingsForm();
  }

  function applyTheme(theme) {
    const t = theme === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', t);
    $('btn-theme-quick').textContent = t === 'dark' ? 'Light' : 'Dark';
    if ($('set-theme')) $('set-theme').value = t;
  }

  // --- Data Loaders ---
  async function loadOverview() {
    const ov = await api('GET', '/api/status');
    state.overview = ov;
    renderOverview(ov);
    return ov;
  }

  async function loadRadar() {
    const data = await api('GET', '/api/connections');
    state.radar = data;
    renderRadar();
  }

  async function loadFirewall() {
    const [fw, rules] = await Promise.all([api('GET', '/api/firewall'), api('GET', '/api/rules')]);
    state.firewall = fw;
    state.rules = rules;
    renderFirewall();
  }

  async function loadSignals() {
    const sig = await api('GET', '/api/signals');
    state.signals = sig;
    renderSignals();
  }

  async function loadEvents() {
    const data = await api('GET', '/api/events');
    state.events = data.events || [];
    renderEvents();
  }

  async function loadCleanerLast() {
    const data = await api('GET', '/api/cleaner/last');
    if (data.scan) {
      state.cleanerScan = data.scan;
      renderCleanerScan(data.scan);
    }
  }

  async function loadQuarantine() {
    const q = await api('GET', '/api/quarantine');
    state.quarantine = q;
    renderQuarantine();
  }

  async function refreshAll(forceBackend = false) {
    const btn = $('btn-refresh-top');
    btn.disabled = true;
    try {
      if (forceBackend) await api('POST', '/api/refresh', {});
      await loadOverview();
      if (state.view === 'radar') await loadRadar();
      else if (state.view === 'firewall') await loadFirewall();
      else if (state.view === 'signals') await loadSignals();
      await loadEvents();
      if (forceBackend) toast('Telemetry refreshed', 'ok');
    } catch (e) {
      toast(e.message, 'err');
    } finally {
      btn.disabled = false;
    }
  }

  // --- Render: Overview ---
  function renderOverview(ov) {
    const m = ov.meta;
    document.title = `${m.appName} — ${ov.headline}`;
    $('app-name').textContent = m.appName;
    $('app-version').textContent = m.version;
    $('ab-name').textContent = `${m.appName} v${m.version}`;
    $('ab-os').textContent = `${m.osLabel} · ${m.goVersion}`;
    $('ab-heap').textContent = `${m.allocMb.toFixed(1)} MB / ${m.sysMb.toFixed(1)} MB`;
    $('ab-rss').textContent = `${m.rssMb.toFixed(1)} MB`;
    $('ab-pid').textContent = `PID ${m.selfPid} · ${fmtDuration(m.uptimeSec)}`;
    $('ab-api').textContent = `http://${m.listenAddr}`;
    $('ab-win').textContent = m.windowMode;
    $('ab-wv2').textContent = m.webView2Found ? 'Installed' : 'Not detected';
    $('sidebar-ram').textContent = `${(m.rssMb || m.sysMb).toFixed(1)} MB`;
    $('set-data-dir').textContent = `Data: ${m.dataDir}  |  Rules: ${m.configFile}`;

    applyTheme(ov.settings.theme);

    // Banners
    $('admin-banner').hidden = m.isAdmin;
    if (!m.isAdmin && m.adminMissingOps && m.adminMissingOps.length) {
      $('admin-banner-text').textContent = `Readable checks are active. Admin is required for: ${m.adminMissingOps.slice(0, 4).join('; ')}.`;
    }
    $('demo-banner').hidden = !m.demoMode;
    if (m.demoMode) $('demo-banner-text').textContent = m.demoNote;

    // Expired leases banner
    const expLeases = ov.expiredLeases || [];
    if (expLeases.length > 0) {
      $('lease-expired-banner').hidden = false;
      const l = expLeases[0];
      $('lease-expired-body').innerHTML = `<strong>Dev Port Lease Expired:</strong> ${esc(l.label)} (<span class="mono">port ${l.port}/${esc(l.protocol)}</span>) passed its timer.`;
      $('lease-expired-actions').innerHTML = `
        <button class="btn btn-sm btn-danger" data-lease-act="revoke" data-lease-id="${esc(l.id)}" type="button">Revoke / Disable</button>
        <button class="btn btn-sm" data-lease-act="extend" data-lease-id="${esc(l.id)}" type="button">Extend +1 hr</button>
        <button class="btn btn-sm btn-primary" data-lease-act="promote" data-lease-id="${esc(l.id)}" type="button">Promote Trusted</button>`;
    } else {
      $('lease-expired-banner').hidden = true;
    }

    // Traffic light hero & sidebar
    const tl = ov.trafficLight || 'amber';
    $('hero-banner').className = `hero-banner status-${tl}`;
    $('hero-kicker').textContent = tl === 'green' ? 'GREEN · BASELINE MATCH' : tl === 'red' ? 'RED · ACTION REQUIRED' : 'AMBER · REVIEW NEEDED';
    $('hero-headline').textContent = ov.headline;
    $('hero-summary').textContent = ov.summary;
    $('brand-icon').className = `brand-mark st-${ov.trayState || tl}`;
    $('sidebar-status-dot').className = `dot-status ${ov.trayState || tl}`;
    $('sidebar-status-text').textContent = ov.settings.alertsPaused ? 'Alerts Paused' : (tl === 'green' ? 'All Clear' : tl === 'red' ? 'Action Required' : 'Review Needed');

    // Nav badges
    const leaseCount = (ov.activeLeases || []).length + expLeases.length;
    $('nav-lease-badge').hidden = leaseCount === 0;
    $('nav-lease-badge').textContent = leaseCount;
    const diffCount = (ov.diff && ov.diff.changes) ? ov.diff.changes.length : 0;
    $('nav-diff-badge').hidden = diffCount === 0;
    $('nav-diff-badge').textContent = diffCount;

    // Connectivity strip
    const ns = ov.network || {};
    $('top-conn-pill').textContent = ns.connected ? `${ns.adapterType} · ${ns.localIp}` : 'Offline';
    $('top-conn-pill').className = `conn-pill mono ${ns.connected ? 'online' : 'offline'}`;
    $('cs-adapter').textContent = ns.connected ? `● ${ns.adapterType}` : '○ Offline';
    $('cs-iface').textContent = ns.interfaceName || '—';
    $('cs-ip').textContent = ns.localIp || '—';
    $('cs-scan').textContent = fmtTime(ov.lastScanAt);
    $('cs-priv').textContent = m.isAdmin ? 'Administrator' : 'Standard User';
    $('cs-priv').className = `badge ${m.isAdmin ? 'green' : 'amber'}`;

    // Pause button sync
    const pauseLbl = ov.livePaused ? 'Resume Feed' : 'Pause Feed';
    $('btn-pause-top').textContent = pauseLbl;
    $('qb-pause').textContent = ov.livePaused ? 'Resume Live Feed' : 'Pause Live Feed';
    $('btn-radar-pause').textContent = ov.livePaused ? 'Resume' : 'Pause';
    $('radar-poll-select').value = String(ov.settings.pollIntervalSec);

    // KPIs
    const k = ov.kpi;
    $('kpi-conn-val').textContent = k.totalConnections;
    $('kpi-conn-sub').textContent = `In: ${k.inboundCount} · Out: ${k.outboundCount}`;
    $('kpi-ports-val').textContent = k.openPorts;
    $('kpi-ports-sub').textContent = `LAN/WAN exposed: ${k.exposedPorts}`;
    $('kpi-ports-sub').className = `kpi-sub mono ${k.exposedPorts > 0 ? 'txt-amber' : ''}`;
    if (k.dropsAvailable) {
      $('kpi-drops-val').textContent = k.dropsLast1h;
      $('kpi-drops-sub').textContent = k.dropsLast1h >= 30 ? 'Spike detected — inspect' : 'From pfirewall.log';
    } else {
      $('kpi-drops-val').textContent = 'OFF';
      $('kpi-drops-sub').textContent = 'Click to enable pfirewall.log';
    }
    if (k.cleanerScanned) {
      $('kpi-clean-val').textContent = fmtBytes(k.reclaimSafeBytes + k.reclaimCautBytes);
      $('kpi-clean-sub').textContent = `Safe: ${fmtBytes(k.reclaimSafeBytes)} · Caution: ${fmtBytes(k.reclaimCautBytes)}`;
    } else {
      $('kpi-clean-val').textContent = 'Dry-Run';
      $('kpi-clean-sub').textContent = 'Click to run safe preview scan';
    }

    // Sparkline
    renderSparkline(ov.sparkline || []);

    // Active leases home card
    const activeL = ov.activeLeases || [];
    $('home-leases-card').hidden = activeL.length === 0;
    if (activeL.length > 0) {
      $('home-leases-list').innerHTML = activeL.map(renderLeaseCardHTML).join('');
    }

    // What changed today
    const diff = ov.diff || {};
    $('diff-status-badge').textContent = diff.hasBaseline ? `${(diff.changes || []).length} diff(s)` : 'No Baseline';
    $('diff-status-badge').className = `badge ${diff.status || 'amber'}`;
    $('diff-summary-text').textContent = diff.summary || '';
    const preview = (diff.changes || []).slice(0, 4);
    if (preview.length === 0) {
      $('diff-preview-list').innerHTML = `<div class="muted-text">${diff.hasBaseline ? 'Matches saved baseline — zero unreviewed changes.' : 'Capture a baseline snapshot to track diffs over time.'}</div>`;
    } else {
      $('diff-preview-list').innerHTML = preview.map((c) => `
        <div class="diff-item ${esc(c.severity)}">
          <span class="badge ${esc(c.severity)}">${esc(c.severity.toUpperCase())}</span>
          <div class="diff-item-body">
            <div class="diff-item-title">${esc(c.title)}</div>
            <div class="diff-item-detail mono">${esc(c.detail)}</div>
          </div>
        </div>`).join('');
    }
  }

  function renderSparkline(samples) {
    const svg = $('sparkline-svg');
    const W = 600, H = 130, pad = 6;
    if (!samples.length) {
      svg.innerHTML = '';
      $('spark-rx-now').textContent = '0 B/s';
      $('spark-tx-now').textContent = '0 B/s';
      $('spark-peak').textContent = 'Peak: 0 B/s';
      return;
    }
    const last = samples[samples.length - 1];
    $('spark-rx-now').textContent = fmtBps(last.rxBps);
    $('spark-tx-now').textContent = fmtBps(last.txBps);
    let maxVal = 1024;
    for (const s of samples) {
      if (s.rxBps > maxVal) maxVal = s.rxBps;
      if (s.txBps > maxVal) maxVal = s.txBps;
    }
    $('spark-peak').textContent = `Peak: ${fmtBps(maxVal)}`;
    const xStep = samples.length > 1 ? (W - pad * 2) / (samples.length - 1) : 0;
    const toPts = (key) => samples.map((s, i) => {
      const x = pad + i * xStep;
      const y = H - pad - ((s[key] || 0) / maxVal) * (H - pad * 2);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    }).join(' ');
    const rxPts = toPts('rxBps');
    const txPts = toPts('txBps');
    const grid = [0.25, 0.5, 0.75].map((f) => `<line x1="0" y1="${(H * f).toFixed(1)}" x2="${W}" y2="${(H * f).toFixed(1)}" stroke="#253247" stroke-width="1" stroke-dasharray="3,4"/>`).join('');
    svg.innerHTML = `${grid}
      <polyline fill="none" stroke="#10b981" stroke-width="2" points="${rxPts}"/>
      <polyline fill="none" stroke="#38bdf8" stroke-width="2" points="${txPts}"/>`;
  }

  // --- Render: Radar ---
  function renderRadar() {
    if (!state.radar) return;
    const q = ($('radar-search').value || '').trim().toLowerCase();
    let list = (state.radar.connections || []).filter((c) => {
      if (state.radarFilter === 'lanwan' && c.scope === 'Loopback') return false;
      if (state.radarFilter === 'listening' && c.state !== 'LISTENING') return false;
      if (state.radarFilter === 'ecosystem' && c.category !== 'ecosystem') return false;
      if (state.radarFilter === 'unknown' && c.category !== 'unknown') return false;
      if (state.radarFilter === 'hightraffic' && !c.highTraffic && (c.rxBps + c.txBps < 10000)) return false;
      if (q) {
        const hay = `${c.processName} ${c.pid} ${c.localIp}:${c.localPort} ${c.remoteIp}:${c.remotePort} ${c.remoteHost} ${c.categoryLabel} ${c.state}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const key = state.radarSortKey;
    const dir = state.radarSortDir;
    list.sort((a, b) => {
      const av = key === 'speed' ? (a.rxBps + a.txBps) : a[key];
      const bv = key === 'speed' ? (b.rxBps + b.txBps) : b[key];
      if (typeof av === 'number' && typeof bv === 'number') return (av - bv) * dir;
      return String(av || '').localeCompare(String(bv || '')) * dir;
    });

    $('radar-empty').hidden = list.length > 0;
    $('radar-tbody').innerHTML = list.slice(0, 250).map((c) => {
      const scopeCls = c.scope === 'Loopback' ? 'safe' : c.scope === 'WAN' ? 'public' : 'lan';
      const catCls = c.category === 'ecosystem' ? 'green' : c.category === 'unknown' ? 'red' : c.category === 'windows-core' ? 'info' : '';
      const tip = c.scope === 'Loopback'
        ? '127.0.0.1 / Loopback: reachable only on this PC.'
        : c.scope === 'LAN' ? 'Local Wi-Fi/Ethernet subnet reachable.' : 'External Internet / Public exposure.';
      const remAddr = c.remotePort ? `${c.remoteIp}:${c.remotePort}` : (c.remoteIp || '*');
      const speedTxt = (c.rxBps || c.txBps) ? `↓${fmtBytes(c.rxBps)}<br>↑${fmtBytes(c.txBps)}` : '—';
      const encPath = esc(c.processPath || '');
      return `<tr>
        <td data-label="App / EXE"><strong>${esc(c.processName)}</strong>${c.adminRequired ? '<span class="row-sub txt-amber">Admin needed for full EXE path</span>' : (c.processPath ? `<span class="row-sub mono" title="${encPath}">${esc(c.processPath)}</span>` : '')}</td>
        <td data-label="PID" class="mono">${c.pid || '—'}</td>
        <td data-label="Proto" class="mono">${esc(c.protocol)}</td>
        <td data-label="Local" class="mono">${esc(c.localIp)}:${c.localPort}${c.unusualPort ? ' <span class="badge red">!</span>' : ''}</td>
        <td data-label="Remote / Host" class="mono">${esc(remAddr)}${c.remoteHost ? `<span class="row-sub">${esc(c.remoteHost)}</span>` : ''}</td>
        <td data-label="Scope"><span class="scope-pill ${scopeCls}" title="${esc(tip)}">${esc(c.scope)}</span></td>
        <td data-label="Speed" class="mono">${speedTxt}</td>
        <td data-label="State" class="mono">${esc(c.state)}</td>
        <td data-label="Category"><span class="badge ${catCls}" title="${esc(c.categoryLabel)}">${esc(c.categoryLabel)}</span></td>
        <td data-label="Actions"><div class="row-actions">
          <button class="btn btn-xs" data-act="copy" data-val="${esc(c.localIp + ':' + c.localPort)}" type="button">Copy</button>
          ${c.processPath ? `<button class="btn btn-xs" data-act="open-loc" data-path="${encPath}" type="button">Folder</button>` : ''}
          <button class="btn btn-xs" data-act="trust" data-name="${esc(c.processName)}" data-port="${c.localPort}" data-proto="${esc(c.protocol)}" type="button">Trust</button>
          <button class="btn btn-xs btn-danger" data-act="block" data-name="${esc(c.processName)}" data-path="${encPath}" data-rip="${esc(c.remoteIp)}" data-port="${c.remotePort || c.localPort}" data-proto="${esc(c.protocol)}" type="button">Block</button>
          ${c.pid > 4 ? `<button class="btn btn-xs btn-danger" data-act="kill" data-pid="${c.pid}" data-name="${esc(c.processName)}" type="button">End</button>` : ''}
        </div></td>
      </tr>`;
    }).join('');
  }

  // --- Render: Firewall & Ecosystem ---
  function renderFirewall() {
    if (!state.firewall) return;
    const b = state.firewall.buckets || {};
    $('fwc-eco').textContent = b['ecosystem'] || 0;
    $('fwc-core').textContent = b['windows-core'] || 0;
    $('fwc-3p').textContent = b['third-party'] || 0;
    $('fwc-unk').textContent = b['unknown'] || 0;

    if (state.firewall.note) {
      $('fw-note-box').hidden = false;
      $('fw-note-box').textContent = state.firewall.note;
    } else {
      $('fw-note-box').hidden = true;
    }

    // Active / expired leases list
    const leases = (state.firewall.leases || []).filter((l) => l.status === 'active' || l.status === 'expiring' || l.status === 'expired');
    $('fw-leases-panel').hidden = leases.length === 0;
    if (leases.length > 0) {
      $('fw-leases-list').innerHTML = leases.map(renderLeaseCardHTML).join('');
    }

    const q = ($('fw-search').value || '').trim().toLowerCase();
    const list = (state.firewall.rules || []).filter((r) => {
      if (r.bucket !== state.fwBucket) return false;
      if (q) {
        const hay = `${r.displayName} ${r.name} ${r.program} ${r.localPort} ${r.scope} ${r.profile}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    $('fw-empty').hidden = list.length > 0;
    $('fw-list').innerHTML = list.map((r) => {
      const expCls = r.exposureLevel === 'public' ? 'public' : r.exposureLevel === 'lan' ? 'lan' : 'safe';
      const tip = r.exposureLevel === 'safe'
        ? '127.0.0.1 / Loopback: accessible only locally on this PC.'
        : r.exposureLevel === 'lan' ? 'Bound to LAN/LocalSubnet: visible to devices on your local network.' : 'Public / Unrestricted exposure: review carefully!';
      const portFirst = parseInt(String(r.localPort || '').split(',')[0], 10) || 3000;
      const isCfg = r.source === 'ecosystem-config';
      return `<div class="rule-card exposure-${r.exposureLevel}">
        <div class="rule-card-head">
          <div>
            <div class="rule-title">${esc(r.displayName || r.name)}</div>
            <div class="row-sub mono">${esc(r.program || 'Any program')}</div>
          </div>
          <span class="scope-pill ${expCls}" title="${esc(tip)}">${esc(r.scope)}</span>
        </div>
        <div class="rule-meta mono">
          <span class="badge ${r.enabled ? 'green' : ''}">${r.enabled ? 'Enabled' : 'Disabled'}</span>
          <span class="badge">${esc(r.direction || 'Both')} · ${esc(r.action)}</span>
          <span class="badge">${esc(r.protocol || 'Any')}:${esc(r.localPort || '*')}</span>
          <span class="badge info">${esc(r.profile || r.source)}</span>
        </div>
        ${r.lease ? `<div class="lease-card ${r.lease.status === 'expired' ? 'expired' : ''}">
          <div class="mono"><strong>Lease:</strong> <span class="lease-timer" data-expires="${esc(r.lease.expiresAt)}">${r.lease.status === 'expired' ? 'EXPIRED' : fmtDuration(r.lease.remainingSec)}</span></div>
        </div>` : ''}
        <div class="rule-actions">
          <button class="btn btn-xs btn-primary" data-fw-act="lease" data-rule-id="${esc(r.matchedRuleId || '')}" data-fw-name="${esc(r.name || '')}" data-label="${esc(r.displayName || r.name)}" data-port="${portFirst}" data-proto="${esc(r.protocol === 'UDP' ? 'UDP' : 'TCP')}" data-scope="${esc(r.exposureLevel === 'safe' ? 'Loopback' : 'LAN')}" type="button">Temporary Lease</button>
          ${isCfg ? `<button class="btn btn-xs" data-fw-act="edit-eco" data-id="${esc(r.matchedRuleId)}" type="button">Edit Rule</button>
                     <button class="btn btn-xs btn-danger" data-fw-act="del-eco" data-id="${esc(r.matchedRuleId)}" data-label="${esc(r.displayName)}" type="button">Delete</button>`
                  : `<button class="btn btn-xs" data-fw-act="toggle-fw" data-name="${esc(r.name)}" data-enable="${!r.enabled}" type="button">${r.enabled ? 'Disable' : 'Enable'}</button>`}
        </div>
      </div>`;
    }).join('');
  }

  function renderLeaseCardHTML(l) {
    const expired = l.status === 'expired';
    return `<div class="lease-card ${expired ? 'expired' : ''}">
      <div><strong>${esc(l.label)}</strong> <span class="badge">${esc(l.scope)}</span></div>
      <div class="mono">${esc(l.protocol)} port ${l.port} · <span class="lease-timer" data-expires="${esc(l.expiresAt)}">${expired ? 'EXPIRED' : fmtDuration(l.remainingSec)}</span></div>
      <div class="row-actions">
        <button class="btn btn-xs btn-danger" data-lease-act="revoke" data-lease-id="${esc(l.id)}" type="button">Revoke</button>
        <button class="btn btn-xs" data-lease-act="extend" data-lease-id="${esc(l.id)}" type="button">+1 hr</button>
        <button class="btn btn-xs btn-primary" data-lease-act="promote" data-lease-id="${esc(l.id)}" type="button">Promote</button>
      </div>
    </div>`;
  }

  // --- Render: Attack Signals & Drop Feed ---
  function renderSignals() {
    if (!state.signals) return;
    const { diff, persistence, dns, dropLog } = state.signals;
    $('baseline-invite').hidden = diff.hasBaseline;
    $('sig-baseline-meta').textContent = diff.hasBaseline
      ? `Baseline captured: ${fmtDateTime(diff.baselineAt)} · Last evaluated: ${fmtTime(diff.evaluatedAt)}`
      : 'Baseline: Not captured yet (click Capture New Baseline)';
    $('sig-diff-count').textContent = `${(diff.changes || []).length} change(s)`;
    $('sig-diff-count').className = `badge ${diff.status}`;
    $('sig-diff-list').innerHTML = (diff.changes || []).length === 0
      ? '<div class="empty-state">All Clear — zero deviations from your saved baseline.</div>'
      : diff.changes.map((c) => `
          <div class="diff-item ${esc(c.severity)}">
            <span class="badge ${esc(c.severity)}">${esc(c.severity.toUpperCase())}</span>
            <div class="diff-item-body">
              <div class="diff-item-title">${esc(c.title)} <span class="badge">${esc(c.category)}</span></div>
              <div class="diff-item-detail mono">${esc(c.detail)}</div>
              <div class="muted-text">${esc(c.recommendation)}</div>
            </div>
          </div>`).join('');

    // Drop Log
    const dl = dropLog || {};
    $('drop-status-msg').textContent = dl.message || (dl.enabled ? `Reading ${dl.logPath}` : 'pfirewall.log is currently disabled.');
    $('btn-toggle-droplog').textContent = dl.enabled ? 'Disable Drop Logging' : 'Enable Firewall Drop Logging';
    $('btn-toggle-droplog').disabled = !dl.supported;
    $('drop-1h').textContent = dl.dropsLast1h || 0;
    $('drop-24h').textContent = dl.dropsLast24h || 0;
    $('drop-spike').textContent = dl.spikeDetected ? 'SPIKE!' : 'Normal';
    $('drop-spike').className = dl.spikeDetected ? 'txt-red' : 'txt-green';

    const showDetails = dl.enabled && (dl.recentEntries || []).length > 0;
    $('drop-breakdowns').hidden = !showDetails;
    $('drop-table-wrap').hidden = !showDetails;
    if (showDetails) {
      renderBarList('drop-top-ips', dl.topRemoteIps || []);
      renderBarList('drop-top-ports', dl.topPorts || []);
      renderBarList('drop-protos', dl.protocols || []);
      $('drop-tbody').innerHTML = dl.recentEntries.slice(0, 40).map((e) => `
        <tr>
          <td data-label="Time" class="mono">${fmtTime(e.timestamp)}</td>
          <td data-label="Dir"><span class="badge">${esc(e.direction || 'DROP')}</span></td>
          <td data-label="Proto" class="mono">${esc(e.protocol)}</td>
          <td data-label="Source" class="mono">${esc(e.srcIp)}:${esc(e.srcPort)}</td>
          <td data-label="Dest" class="mono">${esc(e.dstIp)}:${esc(e.dstPort)}</td>
          <td data-label="Size" class="mono">${esc(e.size)} B</td>
        </tr>`).join('');
    }

    // Persistence
    $('pers-count').textContent = (persistence || []).length;
    $('pers-tbody').innerHTML = (persistence || []).length === 0
      ? '<tr><td colspan="3" class="muted-text">No startup/task entries returned on this platform.</td></tr>'
      : persistence.map((p) => `
          <tr>
            <td data-label="Type"><span class="badge ${p.suspicious ? 'red' : ''}">${esc(p.type)}</span></td>
            <td data-label="Name"><strong>${esc(p.name)}</strong>${p.suspicious ? `<span class="row-sub txt-red">${esc(p.reason)}</span>` : ''}</td>
            <td data-label="Command / Path" class="mono">${esc(p.command)}<span class="row-sub">${esc(p.location)}</span></td>
          </tr>`).join('');

    // DNS
    $('dns-count').textContent = (dns || []).length;
    $('dns-tbody').innerHTML = (dns || []).length === 0
      ? '<tr><td colspan="4" class="muted-text">No DNS cache entries returned.</td></tr>'
      : dns.map((d) => `
          <tr>
            <td data-label="Domain" class="mono">${esc(d.name)}${d.flagged ? ' <span class="badge amber">Review</span>' : ''}</td>
            <td data-label="Type" class="mono">${esc(d.record)}</td>
            <td data-label="Address" class="mono">${esc(d.data)}</td>
            <td data-label="TTL" class="mono">${d.ttl}s</td>
          </tr>`).join('');
  }

  function renderBarList(elId, items) {
    const max = Math.max(1, ...items.map((x) => x.count));
    $(elId).innerHTML = items.map((x) => `
      <div class="bar-row">
        <span class="bar-label mono">${esc(x.label)}</span>
        <div class="bar-track"><div class="bar-fill" style="width:${Math.round((x.count / max) * 100)}%"></div></div>
        <span class="mono">${x.count}</span>
      </div>`).join('');
  }

  // --- Render: Cleaner & Quarantine ---
  async function runCleanerScan(mode) {
    const b1 = $('btn-scan-dryrun'), b2 = $('btn-scan-eod');
    b1.disabled = b2.disabled = true;
    try {
      const scan = await api('POST', '/api/cleaner/scan', { mode });
      state.cleanerScan = scan;
      state.selectedCleanIds.clear();
      state.unlockedHighIds.clear();
      for (const t of scan.targets || []) {
        if (t.selectedDefault && !t.locked && !t.requiresUnlock && t.itemCount > 0) {
          state.selectedCleanIds.add(t.ruleId);
        }
      }
      renderCleanerScan(scan);
      loadOverview();
      toast(`Dry-run ${mode === 'eod' ? 'End-of-Day' : 'full'} scan complete: ${scan.totalItems} item(s)`, 'ok');
    } catch (e) {
      toast(e.message, 'err');
    } finally {
      b1.disabled = b2.disabled = false;
    }
  }

  function renderCleanerScan(scan) {
    $('cl-mode').textContent = scan.mode === 'eod' ? 'End-of-Day Guard (24–48h)' : 'Full Dry-Run Preview';
    $('cl-items').textContent = scan.totalItems;
    $('cl-safe').textContent = fmtBytes(scan.safeBytes);
    $('cl-caut').textContent = fmtBytes(scan.cautionBytes);
    $('cl-locked').textContent = scan.lockedTargets;
    updateCleanButton();

    $('cleaner-targets').innerHTML = (scan.targets || []).map((t) => {
      const riskCls = t.risk === 'low' ? 'green' : t.risk === 'high' ? 'red' : 'amber';
      const checked = state.selectedCleanIds.has(t.ruleId);
      const unlocked = state.unlockedHighIds.has(t.ruleId);
      const disabled = t.locked || t.itemCount === 0 || (t.requiresUnlock && !unlocked);
      const samples = (t.sampleFiles || []).map((f) => `<li><span class="mono">${esc(f.path)}</span><span class="mono">${fmtBytes(f.sizeBytes)}</span></li>`).join('');
      return `<div class="clean-card risk-${esc(t.risk)} ${t.locked ? 'locked' : ''}">
        <div class="clean-card-top">
          <div class="clean-check-wrap">
            <input type="checkbox" data-clean-cb="${esc(t.ruleId)}" ${checked ? 'checked' : ''} ${disabled ? 'disabled' : ''}>
            <div>
              <div class="clean-title">${esc(t.name)}</div>
              <div class="rule-meta">
                <span class="badge ${riskCls}">Risk: ${esc(t.risk.toUpperCase())}</span>
                ${t.locked ? `<span class="badge red">${esc(t.lockReason || 'LOCKED — App Running')}</span>` : ''}
                ${t.requiresUnlock && !t.locked ? `<span class="badge red">Locked by Default</span>` : ''}
                <span class="badge">${esc(t.affectedApps)}</span>
                ${t.newestFileAge ? `<span class="badge info">Newest: ${esc(t.newestFileAge)}</span>` : ''}
              </div>
            </div>
          </div>
          <div class="mono" style="text-align:right">
            <strong>${fmtBytes(t.totalBytes)}</strong>
            <div class="row-sub">${t.itemCount} file(s)</div>
          </div>
        </div>
        <div class="clean-warning">${esc(t.impactWarning)}</div>
        ${t.requiresUnlock && !t.locked && t.itemCount > 0 ? `<label class="unlock-row">
          <input type="checkbox" data-unlock-cb="${esc(t.ruleId)}" ${unlocked ? 'checked' : ''}>
          I understand the high-impact warning and want to unlock this target for soft quarantine
        </label>` : ''}
        ${samples ? `<details class="sample-details"><summary>Preview top ${t.sampleFiles.length} file(s)</summary><ul class="sample-files">${samples}</ul></details>` : ''}
      </div>`;
    }).join('');
  }

  function updateCleanButton() {
    const btn = $('btn-clean-selected');
    const n = state.selectedCleanIds.size;
    btn.disabled = n === 0;
    btn.textContent = n === 0 ? 'Move Selected to Quarantine' : `Move ${n} Target(s) to Quarantine`;
  }

  function renderQuarantine() {
    if (!state.quarantine) return;
    const q = state.quarantine;
    $('q-tab-count').textContent = q.totalItems;
    $('q-usage').textContent = `${fmtBytes(q.totalBytes)} / ${q.diskCapMb} MB (${q.retentionHours}h retention)`;
    const filter = ($('q-search').value || '').trim().toLowerCase();
    const items = (q.items || []).filter((it) => {
      if (!filter) return true;
      return `${it.originalPath} ${it.category} ${it.appTag}`.toLowerCase().includes(filter);
    });
    $('q-empty').hidden = items.length > 0;
    $('q-tbody').innerHTML = items.map((it) => `
      <tr>
        <td data-label="Select"><input type="checkbox" data-q-cb="${esc(it.id)}" ${state.selectedQIds.has(it.id) ? 'checked' : ''}></td>
        <td data-label="Original Path" class="mono">${esc(it.originalPath)}${it.missing ? ' <span class="badge red">Missing</span>' : ''}</td>
        <td data-label="Category / App"><span class="badge">${esc(it.category)}</span><span class="row-sub">${esc(it.appTag)}</span></td>
        <td data-label="Size" class="mono">${fmtBytes(it.sizeBytes)}</td>
        <td data-label="Quarantined" class="mono">${fmtDateTime(it.timestamp)}</td>
        <td data-label="Expires" class="mono">${it.expired ? '<span class="badge red">Expired</span>' : fmtDateTime(it.expiresAt)}</td>
        <td data-label="Actions"><div class="row-actions">
          <button class="btn btn-xs btn-primary" data-q-act="restore" data-id="${esc(it.id)}" type="button">Restore</button>
          <button class="btn btn-xs" data-q-act="open-orig" data-path="${esc(it.originalPath)}" type="button">Location</button>
        </div></td>
      </tr>`).join('');
  }

  // --- Render: Settings ---
  function populateSettingsForm() {
    if (!state.overview) return;
    const s = state.overview.settings;
    $('set-start-win').checked = !!s.startWithWindows;
    $('set-min-tray').checked = !!s.minimizeToTray;
    $('set-eod-rem').checked = !!s.endOfDayReminder;
    $('set-net-alert').checked = !!s.internetConnectAlert;
    $('set-toasts').checked = !!s.trayToastAlerts;
    $('set-alerts-paused').checked = !!s.alertsPaused;
    $('set-poll').value = String(s.pollIntervalSec);
    $('set-theme').value = s.theme || 'dark';
    $('set-q-ret').value = String(s.quarantineRetentionHr || 48);
    $('set-q-cap').value = String(s.quarantineDiskCapMB || 2048);
  }

  // --- Render: Event Drawer ---
  function renderEvents() {
    const body = $('drawer-body');
    const items = state.events.filter((e) => {
      if (state.logClearedAfter && e.timestamp <= state.logClearedAfter) return false;
      if (state.logFilter !== 'ALL' && e.level !== state.logFilter) return false;
      return true;
    });
    $('drawer-count').textContent = items.length;
    body.innerHTML = items.map((e) => `<div class="log-line">
      <span class="log-ts">${fmtTime(e.timestamp)}</span>
      <span class="log-lvl ${esc(e.level)}">[${esc(e.level)}]</span>
      <span class="log-src">[${esc(e.source)}]</span>
      <span>${esc(e.message)}</span>
    </div>`).join('');
    if (!state.logPaused) body.scrollTop = body.scrollHeight;
  }

  function toggleDrawer(force) {
    const d = $('log-drawer');
    const open = typeof force === 'boolean' ? force : d.dataset.open !== 'true';
    d.dataset.open = String(open);
    $('drawer-chevron').textContent = open ? '▼' : '▲';
    if (open) loadEvents();
  }

  // --- Rules Modal Helpers ---
  function openEcoModal(rule = null) {
    $('eco-modal-title').textContent = rule ? `Edit Rule: ${rule.name}` : 'Add Ecosystem Rule';
    $('eco-id').value = rule ? rule.id : '';
    $('eco-name').value = rule ? rule.name : '';
    $('eco-category').value = rule ? rule.category : 'ecosystem';
    $('eco-desc').value = rule ? rule.description : '';
    $('eco-procs').value = rule && rule.processNames ? rule.processNames.join(', ') : '';
    $('eco-ports').value = rule && rule.ports ? rule.ports.join(', ') : '';
    $('eco-proto').value = rule && rule.protocol ? rule.protocol : 'TCP';
    $('eco-dir').value = rule && rule.direction ? rule.direction : 'Both';
    const sc = (rule && rule.allowedScopes) || ['Loopback'];
    $('eco-sc-loop').checked = sc.includes('Loopback');
    $('eco-sc-lan').checked = sc.includes('LAN');
    $('eco-sc-wan').checked = sc.includes('WAN');
    $('eco-notes').value = rule ? (rule.notes || '') : '';
    openModal('modal-eco-rule');
  }

  async function openRawRulesModal() {
    const rules = await api('GET', '/api/rules');
    state.rules = rules;
    $('raw-json-area').value = JSON.stringify(rules, null, 2);
    $('raw-json-err').hidden = true;
    openModal('modal-raw-json');
  }

  function openLeaseModal(opts = {}) {
    $('ls-rule-id').value = opts.ruleId || '';
    $('ls-fw-name').value = opts.fwName || '';
    $('ls-label').value = opts.label || '';
    $('ls-port').value = opts.port || 3000;
    $('ls-proto').value = opts.proto || 'TCP';
    $('ls-scope').value = opts.scope || 'LAN';
    $('ls-min').value = 60;
    openModal('modal-lease');
  }

  // --- Wire Events ---
  function wireEvents() {
    // Sidebar nav & KPI jump links
    document.querySelectorAll('.nav-item').forEach((b) => b.addEventListener('click', () => switchView(b.dataset.view)));
    document.addEventListener('click', async (ev) => {
      const goto = ev.target.closest('[data-goto]');
      if (goto) { switchView(goto.dataset.goto); return; }

      const closeM = ev.target.closest('[data-close-modal]');
      if (closeM) { closeModal(closeM.dataset.closeModal); return; }

      // Lease action buttons (home banner, home card, firewall panel)
      const la = ev.target.closest('[data-lease-act]');
      if (la) {
        const id = la.dataset.leaseId, act = la.dataset.leaseAct;
        try {
          const r = await api('POST', `/api/leases/${encodeURIComponent(id)}/${act}`, {});
          toast(r.warning ? `Updated (${r.warning})` : `Lease ${act}d`, r.warning ? 'warn' : 'ok');
          refreshAll();
        } catch (e) { toast(e.message, 'err'); }
        return;
      }

      // Lease preset buttons inside modal
      const lp = ev.target.closest('[data-lease-min]');
      if (lp) { $('ls-min').value = lp.dataset.leaseMin; return; }

      // Radar row actions
      const act = ev.target.closest('[data-act]');
      if (act) {
        const kind = act.dataset.act;
        if (kind === 'copy') {
          try { await navigator.clipboard.writeText(act.dataset.val); toast(`Copied ${act.dataset.val}`, 'ok'); }
          catch { toast(act.dataset.val, 'info'); }
        } else if (kind === 'open-loc') {
          api('POST', '/api/process/open-location', { path: act.dataset.path })
            .then(() => toast('Opened file location', 'ok')).catch((e) => toast(e.message, 'err'));
        } else if (kind === 'trust') {
          openEcoModal({ name: act.dataset.name, processNames: [act.dataset.name], ports: Number(act.dataset.port) ? [Number(act.dataset.port)] : [], protocol: act.dataset.proto, allowedScopes: ['Loopback', 'LAN'], direction: 'Both', category: 'ecosystem' });
        } else if (kind === 'block') {
          confirmAction('Create Outbound Firewall Block Rule',
            `<p>Block <strong>${esc(act.dataset.name)}</strong> (<span class="mono">${esc(act.dataset.rip)}:${esc(act.dataset.port)}/${esc(act.dataset.proto)}</span>)?</p><p class="muted-text">Requires Administrator privileges on Windows.</p>`,
            'Create Block Rule', async () => {
              await api('POST', '/api/firewall/block', {
                displayName: `Block ${act.dataset.name} (${act.dataset.port})`,
                program: act.dataset.path, remoteIp: act.dataset.rip,
                port: Number(act.dataset.port) || 0, protocol: act.dataset.proto,
              });
              toast('Block rule created', 'ok');
              refreshAll();
            });
        } else if (kind === 'kill') {
          confirmAction('End Process',
            `<p>Terminate <strong>${esc(act.dataset.name)}</strong> (PID <span class="mono">${act.dataset.pid}</span>)? Unsaved work in that app may be lost.</p>`,
            'End Process', async () => {
              await api('POST', '/api/process/kill', { pid: Number(act.dataset.pid) });
              toast(`Terminated PID ${act.dataset.pid}`, 'ok');
              refreshAll();
            });
        }
        return;
      }

      // Firewall card actions
      const fwa = ev.target.closest('[data-fw-act]');
      if (fwa) {
        const a = fwa.dataset.fwAct;
        if (a === 'lease') {
          openLeaseModal({ ruleId: fwa.dataset.ruleId, fwName: fwa.dataset.fwName, label: fwa.dataset.label, port: Number(fwa.dataset.port), proto: fwa.dataset.proto, scope: fwa.dataset.scope });
        } else if (a === 'edit-eco') {
          const rule = ((state.rules && state.rules.ecosystemRules) || []).find((x) => x.id === fwa.dataset.id);
          if (rule) openEcoModal(rule);
        } else if (a === 'del-eco') {
          confirmAction('Delete Ecosystem Rule', `<p>Remove <strong>${esc(fwa.dataset.label)}</strong> from <code>config/rules.json</code>?</p>`, 'Delete', async () => {
            await api('DELETE', `/api/rules/ecosystem/${encodeURIComponent(fwa.dataset.id)}`);
            toast('Rule removed', 'ok');
            loadFirewall();
          });
        } else if (a === 'toggle-fw') {
          const enable = fwa.dataset.enable === 'true';
          confirmAction(enable ? 'Enable Firewall Rule' : 'Disable Firewall Rule',
            `<p>${enable ? 'Enable' : 'Disable'} firewall rule <strong class="mono">${esc(fwa.dataset.name)}</strong>?</p>`,
            enable ? 'Enable' : 'Disable', async () => {
              await api('POST', '/api/firewall/toggle', { name: fwa.dataset.name, enable });
              toast(`Rule ${enable ? 'enabled' : 'disabled'}`, 'ok');
              loadFirewall();
            });
        }
        return;
      }

      // Quarantine row actions
      const qa = ev.target.closest('[data-q-act]');
      if (qa) {
        if (qa.dataset.qAct === 'restore') {
          try {
            const r = await api('POST', '/api/quarantine/restore', { ids: [qa.dataset.id], restoreAll: false });
            toast(`Restored ${r.restored} item(s)`, r.errors && r.errors.length ? 'warn' : 'ok');
            loadQuarantine();
          } catch (e) { toast(e.message, 'err'); }
        } else if (qa.dataset.qAct === 'open-orig') {
          api('POST', '/api/process/open-location', { path: qa.dataset.path }).catch((e) => toast(e.message, 'err'));
        }
      }
    });

    // Confirm modal OK
    $('confirm-ok-btn').addEventListener('click', async () => {
      const fn = state.confirmCallback;
      closeModal('modal-confirm');
      if (fn) {
        try { await fn(); } catch (e) { toast(e.message, 'err'); }
      }
    });

    // Topbar & Quick Actions
    $('btn-refresh-top').addEventListener('click', () => refreshAll(true));
    $('qb-refresh').addEventListener('click', () => refreshAll(true));
    $('btn-radar-refresh').addEventListener('click', () => refreshAll(true));
    const togglePause = async () => {
      const next = !(state.overview && state.overview.livePaused);
      await api('POST', '/api/pause', { paused: next });
      await loadOverview();
    };
    $('btn-pause-top').addEventListener('click', togglePause);
    $('qb-pause').addEventListener('click', togglePause);
    $('btn-radar-pause').addEventListener('click', togglePause);
    $('btn-theme-quick').addEventListener('click', async () => {
      const cur = document.documentElement.getAttribute('data-theme');
      const next = cur === 'dark' ? 'light' : 'dark';
      applyTheme(next);
      if (state.overview) {
        const s = { ...state.overview.settings, theme: next };
        await api('PUT', '/api/settings', s);
        state.overview.settings = s;
      }
    });

    $('btn-banner-admin').addEventListener('click', () => {
      api('POST', '/api/system/restart-admin', {}).then(() => toast('Requesting Administrator restart (UAC)…', 'info')).catch((e) => toast(e.message, 'err'));
    });

    // Baseline actions
    const captureBaseline = (ask = false) => {
      const run = async () => {
        await api('POST', '/api/baseline/capture', {});
        toast('Saved new clean baseline snapshot', 'ok');
        refreshAll();
      };
      if (ask) confirmAction('Capture New Baseline', '<p>Overwrite <code>data/baseline.json</code> with the current live ports, firewall rules, and startup entries?</p>', 'Save Baseline', run);
      else run().catch((e) => toast(e.message, 'err'));
    };
    $('btn-hero-baseline').addEventListener('click', () => captureBaseline(!!(state.overview && state.overview.diff.hasBaseline)));
    $('btn-accept-baseline').addEventListener('click', () => captureBaseline(true));
    $('btn-invite-baseline').addEventListener('click', () => captureBaseline(false));
    $('btn-sig-capture').addEventListener('click', () => captureBaseline(true));
    $('btn-set-baseline').addEventListener('click', () => captureBaseline(true));
    $('btn-inspect-diff').addEventListener('click', () => switchView('signals'));

    // Quick cleaner / EOD triggers
    const goScan = (mode) => { switchView('cleaner'); switchCleanerTab('scan'); runCleanerScan(mode); };
    $('btn-hero-eod').addEventListener('click', () => goScan('eod'));
    $('qb-eod').addEventListener('click', () => goScan('eod'));
    $('qb-clean').addEventListener('click', () => goScan('full'));
    $('btn-scan-dryrun').addEventListener('click', () => runCleanerScan('full'));
    $('btn-scan-eod').addEventListener('click', () => runCleanerScan('eod'));

    // Export buttons
    $('btn-export-json').addEventListener('click', () => downloadWithAuth('/api/export/json', 'pc-pulse-guard-snapshot.json'));
    $('btn-export-html').addEventListener('click', () => downloadWithAuth('/api/export/html', 'pc-pulse-guard-report.html'));
    $('btn-export-html-home').addEventListener('click', () => downloadWithAuth('/api/export/html', 'pc-pulse-guard-report.html'));

    // Radar filters & sort
    $('radar-search').addEventListener('input', renderRadar);
    $('radar-chips').addEventListener('click', (ev) => {
      const ch = ev.target.closest('[data-filter]');
      if (!ch) return;
      state.radarFilter = ch.dataset.filter;
      document.querySelectorAll('#radar-chips .chip').forEach((c) => c.classList.toggle('active', c === ch));
      renderRadar();
    });
    document.querySelectorAll('#radar-table th[data-sort]').forEach((th) => {
      th.addEventListener('click', () => {
        const k = th.dataset.sort;
        if (state.radarSortKey === k) state.radarSortDir *= -1;
        else { state.radarSortKey = k; state.radarSortDir = 1; }
        renderRadar();
      });
    });
    $('radar-poll-select').addEventListener('change', async (ev) => {
      if (!state.overview) return;
      const s = { ...state.overview.settings, pollIntervalSec: Number(ev.target.value) };
      await api('PUT', '/api/settings', s);
      state.overview.settings = s;
      schedulePolling(s.pollIntervalSec);
      toast(`Polling interval updated`, 'ok');
    });

    // Firewall tabs & modals
    $('fw-tabs').addEventListener('click', (ev) => {
      const t = ev.target.closest('[data-bucket]');
      if (!t) return;
      state.fwBucket = t.dataset.bucket;
      document.querySelectorAll('#fw-tabs .tab').forEach((b) => b.classList.toggle('active', b === t));
      renderFirewall();
    });
    $('fw-search').addEventListener('input', renderFirewall);
    $('btn-add-eco-rule').addEventListener('click', () => openEcoModal(null));
    $('btn-edit-raw-rules').addEventListener('click', openRawRulesModal);
    $('btn-set-rules').addEventListener('click', openRawRulesModal);

    $('eco-rule-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const ports = $('eco-ports').value.split(',').map((s) => parseInt(s.trim(), 10)).filter((n) => n >= 1 && n <= 65535);
      const procs = $('eco-procs').value.split(',').map((s) => s.trim()).filter(Boolean);
      const scopes = [];
      if ($('eco-sc-loop').checked) scopes.push('Loopback');
      if ($('eco-sc-lan').checked) scopes.push('LAN');
      if ($('eco-sc-wan').checked) scopes.push('WAN');
      try {
        await api('POST', '/api/rules/ecosystem', {
          id: $('eco-id').value || undefined,
          name: $('eco-name').value.trim(),
          category: $('eco-category').value,
          description: $('eco-desc').value.trim(),
          processNames: procs,
          ports,
          protocol: $('eco-proto').value,
          direction: $('eco-dir').value,
          allowedScopes: scopes.length ? scopes : ['Loopback'],
          enabled: true,
          trusted: true,
          notes: $('eco-notes').value.trim(),
        });
        closeModal('modal-eco-rule');
        toast('Ecosystem rule saved', 'ok');
        loadFirewall();
      } catch (e) { toast(e.message, 'err'); }
    });

    $('btn-format-json').addEventListener('click', () => {
      try {
        $('raw-json-area').value = JSON.stringify(JSON.parse($('raw-json-area').value), null, 2);
        $('raw-json-err').hidden = true;
      } catch (e) {
        $('raw-json-err').hidden = false;
        $('raw-json-err').textContent = `JSON syntax error: ${e.message}`;
      }
    });
    $('btn-save-raw-json').addEventListener('click', async () => {
      let parsed;
      try {
        parsed = JSON.parse($('raw-json-area').value);
      } catch (e) {
        $('raw-json-err').hidden = false;
        $('raw-json-err').textContent = `JSON syntax error: ${e.message}`;
        return;
      }
      try {
        await api('PUT', '/api/rules', parsed);
        closeModal('modal-raw-json');
        toast('Validated and saved config/rules.json', 'ok');
        loadFirewall();
      } catch (e) {
        $('raw-json-err').hidden = false;
        $('raw-json-err').textContent = e.message;
      }
    });

    $('lease-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        await api('POST', '/api/leases', {
          ruleId: $('ls-rule-id').value,
          firewallRule: $('ls-fw-name').value,
          label: $('ls-label').value.trim(),
          port: Number($('ls-port').value),
          protocol: $('ls-proto').value,
          scope: $('ls-scope').value,
          durationMin: Number($('ls-min').value) || 60,
        });
        closeModal('modal-lease');
        toast('Temporary Dev Port Lease started', 'ok');
        refreshAll();
      } catch (e) { toast(e.message, 'err'); }
    });

    // Drop log toggle
    const toggleDropLog = async () => {
      const en = !(state.overview && state.overview.dropLogEnabled);
      try {
        await api('POST', '/api/firewall/drop-logging', { enable: en });
        toast(`Firewall drop logging ${en ? 'enabled' : 'disabled'}`, 'ok');
        refreshAll();
      } catch (e) { toast(e.message, 'err'); }
    };
    $('btn-toggle-droplog').addEventListener('click', toggleDropLog);
    $('btn-set-droplog').addEventListener('click', toggleDropLog);

    // Cleaner sub-tabs & checkboxes
    function switchCleanerTab(tab) {
      document.querySelectorAll('#cleaner-tabs .tab').forEach((b) => b.classList.toggle('active', b.dataset.ctab === tab));
      $('ctab-scan').hidden = tab !== 'scan';
      $('ctab-quarantine').hidden = tab !== 'quarantine';
      if (tab === 'quarantine') loadQuarantine();
    }
    window._switchCleanerTab = switchCleanerTab;
    $('cleaner-tabs').addEventListener('click', (ev) => {
      const t = ev.target.closest('[data-ctab]');
      if (t) switchCleanerTab(t.dataset.ctab);
    });

    $('cleaner-targets').addEventListener('change', (ev) => {
      const unlockId = ev.target.dataset.unlockCb;
      if (unlockId) {
        if (ev.target.checked) state.unlockedHighIds.add(unlockId);
        else { state.unlockedHighIds.delete(unlockId); state.selectedCleanIds.delete(unlockId); }
        renderCleanerScan(state.cleanerScan);
        return;
      }
      const cbId = ev.target.dataset.cleanCb;
      if (cbId) {
        if (ev.target.checked) state.selectedCleanIds.add(cbId);
        else state.selectedCleanIds.delete(cbId);
        updateCleanButton();
      }
    });

    $('btn-clean-selected').addEventListener('click', () => {
      const ids = Array.from(state.selectedCleanIds);
      const unlockIds = Array.from(state.unlockedHighIds);
      const highSelected = (state.cleanerScan.targets || []).some((t) => ids.includes(t.ruleId) && t.requiresUnlock);
      confirmAction('Move Selected Items to Soft Quarantine',
        `<p>Move <strong>${ids.length} selected target(s)</strong> into hidden <code>_quarantine/</code>?</p>${highSelected ? '<p class="txt-red"><strong>Warning:</strong> You included a high-impact target (cookies/recent/recovery).</p>' : ''}<p class="muted-text">Files are held safely for restore until retention expires.</p>`,
        'Move to Quarantine', async () => {
          const res = await api('POST', '/api/cleaner/quarantine', { ruleIds: ids, unlockHighIds: unlockIds });
          state.selectedCleanIds.clear();
          toast(`Quarantined ${res.quarantinedCount} item(s) (${fmtBytes(res.quarantinedBytes)})`, res.skippedLocked ? 'warn' : 'ok');
          await loadCleanerLast();
          await loadQuarantine();
          await loadOverview();
        });
    });

    // Quarantine controls
    $('q-search').addEventListener('input', renderQuarantine);
    $('q-check-all').addEventListener('change', (ev) => {
      state.selectedQIds.clear();
      if (ev.target.checked && state.quarantine) {
        (state.quarantine.items || []).forEach((it) => state.selectedQIds.add(it.id));
      }
      renderQuarantine();
    });
    $('q-tbody').addEventListener('change', (ev) => {
      const id = ev.target.dataset.qCb;
      if (!id) return;
      if (ev.target.checked) state.selectedQIds.add(id);
      else state.selectedQIds.delete(id);
    });
    $('btn-q-restore-sel').addEventListener('click', async () => {
      const ids = Array.from(state.selectedQIds);
      if (!ids.length) { toast('Select at least one quarantined item', 'warn'); return; }
      const r = await api('POST', '/api/quarantine/restore', { ids, restoreAll: false });
      state.selectedQIds.clear();
      toast(`Restored ${r.restored} item(s)`, 'ok');
      loadQuarantine();
    });
    $('btn-q-restore-all').addEventListener('click', () => {
      confirmAction('Restore All Quarantine Items', '<p>Move every item in <code>_quarantine/</code> back to its original path (recreating missing folders if needed)?</p>', 'Restore All', async () => {
        const r = await api('POST', '/api/quarantine/restore', { restoreAll: true });
        state.selectedQIds.clear();
        toast(`Restored ${r.restored} item(s)`, 'ok');
        loadQuarantine();
      });
    });
    $('btn-q-purge-exp').addEventListener('click', () => {
      confirmAction('Purge Expired Quarantine Items', '<p>Permanently delete only items that have passed their retention period? This cannot be undone.</p>', 'Purge Expired', async () => {
        const r = await api('POST', '/api/quarantine/purge', { expiredOnly: true });
        toast(`Purged ${r.purged} expired item(s), freed ${fmtBytes(r.freedBytes)}`, 'ok');
        loadQuarantine();
      });
    });

    // Settings save
    $('btn-save-settings').addEventListener('click', async () => {
      const s = {
        startWithWindows: $('set-start-win').checked,
        minimizeToTray: $('set-min-tray').checked,
        endOfDayReminder: $('set-eod-rem').checked,
        internetConnectAlert: $('set-net-alert').checked,
        trayToastAlerts: $('set-toasts').checked,
        alertsPaused: $('set-alerts-paused').checked,
        pollIntervalSec: Number($('set-poll').value),
        theme: $('set-theme').value,
        quarantineRetentionHr: Number($('set-q-ret').value),
        quarantineDiskCapMB: Number($('set-q-cap').value) || 2048,
        port: (state.overview && state.overview.settings.port) || 0,
        firstRunCompleted: true,
      };
      try {
        await api('PUT', '/api/settings', s);
        applyTheme(s.theme);
        schedulePolling(s.pollIntervalSec);
        toast('Settings saved', 'ok');
        loadOverview();
      } catch (e) { toast(e.message, 'err'); }
    });
    $('btn-create-shortcuts').addEventListener('click', () => {
      api('POST', '/api/system/create-shortcuts', {}).then(() => toast('Created Desktop & Start Menu shortcuts', 'ok')).catch((e) => toast(e.message, 'err'));
    });
    $('btn-open-datadir').addEventListener('click', () => {
      api('POST', '/api/system/open-data-dir', {}).catch((e) => toast(e.message, 'err'));
    });
    $('btn-quit-app').addEventListener('click', () => {
      confirmAction('Quit PC Pulse Guard', '<p>Stop background tray monitoring and exit completely?</p>', 'Quit Completely', async () => {
        await api('POST', '/api/system/quit', {});
        toast('Shutting down…', 'info');
      });
    });

    // Activity Drawer
    $('btn-drawer-toggle').addEventListener('click', () => toggleDrawer());
    $('btn-toggle-drawer-side').addEventListener('click', () => toggleDrawer());
    $('btn-drawer-mobile').addEventListener('click', () => toggleDrawer());
    $('qb-drawer').addEventListener('click', () => toggleDrawer());
    $('drawer-filters').addEventListener('click', (ev) => {
      const ch = ev.target.closest('[data-lvl]');
      if (!ch) return;
      state.logFilter = ch.dataset.lvl;
      document.querySelectorAll('#drawer-filters .chip').forEach((c) => c.classList.toggle('active', c === ch));
      renderEvents();
    });
    $('btn-log-pause').addEventListener('click', () => {
      state.logPaused = !state.logPaused;
      $('btn-log-pause').textContent = state.logPaused ? 'Resume Scroll' : 'Pause Scroll';
    });
    $('btn-log-copy').addEventListener('click', async () => {
      const text = $('drawer-body').innerText;
      try { await navigator.clipboard.writeText(text); toast('Copied visible log entries', 'ok'); }
      catch { toast('Copy failed in this browser context', 'warn'); }
    });
    $('btn-log-clear').addEventListener('click', () => {
      state.logClearedAfter = new Date().toISOString();
      renderEvents();
    });
    $('btn-log-export').addEventListener('click', () => {
      const blob = new Blob([$('drawer-body').innerText], { type: 'text/plain;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a'); a.href = url; a.download = 'pc-pulse-guard-log.txt';
      a.click(); URL.revokeObjectURL(url);
    });

    // Keyboard Shortcuts
    document.addEventListener('keydown', (ev) => {
      if (ev.key === 'Escape') {
        document.querySelectorAll('.modal-backdrop').forEach((m) => { m.hidden = true; });
        toggleDrawer(false);
      } else if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === 'k') {
        ev.preventDefault();
        switchView('radar');
        setTimeout(() => $('radar-search').focus(), 40);
      } else if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === 'r') {
        ev.preventDefault();
        refreshAll(true);
      }
    });
  }

  function schedulePolling(sec) {
    if (state.pollTimer) clearInterval(state.pollTimer);
    if (!sec || sec <= 0) return;
    state.pollTimer = setInterval(() => {
      if (state.overview && state.overview.livePaused) return;
      loadOverview().catch(() => {});
      if (state.view === 'radar') loadRadar().catch(() => {});
      if ($('log-drawer').dataset.open === 'true') loadEvents().catch(() => {});
      api('POST', '/api/ping', {}).catch(() => {});
    }, Math.max(2, sec) * 1000);
  }

  // Live 1-second countdown ticker for Dev Port Leases
  function startCountdownTicker() {
    if (state.countdownTimer) clearInterval(state.countdownTimer);
    state.countdownTimer = setInterval(() => {
      document.querySelectorAll('[data-expires]').forEach((el) => {
        const exp = new Date(el.dataset.expires).getTime();
        const rem = Math.floor((exp - Date.now()) / 1000);
        el.textContent = rem <= 0 ? 'EXPIRED' : fmtDuration(rem);
      });
    }, 1000);
  }

  // --- Boot ---
  async function init() {
    wireEvents();
    startCountdownTicker();
    if (!authToken) {
      $('hero-headline').textContent = 'Session Token Missing';
      $('hero-summary').textContent = 'Open PC Pulse Guard via its desktop shortcut or System Tray icon so a secure session token is provided.';
      return;
    }
    try {
      const ov = await loadOverview();
      await loadEvents();
      await loadQuarantine();
      api('POST', '/api/ping', {}).catch(() => {});
      schedulePolling(ov.settings.pollIntervalSec || 5);
      switchView(initialView);
      if (initialAction === 'scan') { switchView('cleaner'); runCleanerScan('full'); }
      else if (initialAction === 'eod') { switchView('cleaner'); runCleanerScan('eod'); }
    } catch (e) {
      $('hero-headline').textContent = 'Could Not Connect to Local Monitor';
      $('hero-summary').textContent = e.message;
    }
  }

  init();
})();
