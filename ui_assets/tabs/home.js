import { bridge } from '/bridge.js';

function formatBytes(bytes) {
  const n = Math.max(0, Number(bytes) || 0);
  if (n < 1024) return `${n.toFixed(0)} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)} ${units[i]}`;
}

function formatSpeed(bps) {
  const n = Number(bps) || 0;
  if (n <= 0) return '0 B/s';
  return `${formatBytes(n)}/s`;
}

function formatUptime(sec) {
  const total = Math.max(0, Math.floor(Number(sec) || 0));
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  const pad = (x) => String(x).padStart(2, '0');
  if (h > 0) return `${h}h ${pad(m)}m`;
  return `${pad(m)}m ${pad(s)}s`;
}

function formatTimerRemaining(sec) {
  const total = Math.max(0, Math.floor(Number(sec) || 0));
  if (total >= 3600) {
    const h = Math.floor(total / 3600);
    const m = Math.floor((total % 3600) / 60);
    return `${h}h ${m}m`;
  }
  const m = Math.floor(total / 60);
  const s = total % 60;
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

function resolvePowerState(stateUpper, hasError) {
  switch (stateUpper) {
    case 'RUNNING':
      return 'connected';
    case 'STARTING':
    case 'STOPPING':
    case 'REAUTHING':
      return 'connecting';
    case 'DEGRADED':
      return 'degraded';
    case 'STOPPED':
      return hasError ? 'error' : 'idle';
    default:
      return 'idle';
  }
}

function isHealthyBadge(badge) {
  return badge === 'ACTIVE' || badge === 'SHARED' || badge === 'BACKUP' || badge === 'STANDBY';
}

function tunnelDotClass(badge, isStopped) {
  if (!isStopped && isHealthyBadge(badge)) return 'status-dot is-green';
  if (!isStopped && (badge === 'STARTING' || badge === 'SLOW')) return 'status-dot is-amber';
  return 'status-dot is-slate';
}

function tunnelBadgeClass(badge, isStopped) {
  if (isStopped || badge === 'OFFLINE') return 'badge-pill is-slate';
  if (badge === 'ACTIVE' || badge === 'SHARED') return 'badge-pill is-green';
  if (badge === 'BACKUP' || badge === 'STANDBY') return 'badge-pill is-blue';
  if (badge === 'STARTING' || badge === 'SLOW') return 'badge-pill is-amber';
  return 'badge-pill is-slate';
}

export function createHomeTab(container, opts = {}) {
  container.innerHTML = `
    <section class="glass-card home-hero" aria-label="Tunnel power control">
      <div class="hero-floating-stack">
        <button id="home-timer-btn" class="hero-timer-pill" type="button" aria-label="Auto-disconnect timer">
        <svg class="hero-timer-icon" width="12" height="12" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <circle cx="8" cy="8.5" r="5.5" stroke="currentColor" stroke-width="1.5"/>
          <path d="M8 5.5v3.2l2.1 1.3" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>
          <path d="M6.2 1.8h3.6" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>
        </svg>
        <span class="hero-timer-label tabular-nums num" id="home-timer-label">Timer</span>
      </button>
        <button id="home-sysproxy-btn" class="hero-globe" type="button" role="switch" aria-checked="false" aria-label="Toggle System Proxy" title="System Proxy (Off)">
          <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.65" aria-hidden="true">
            <circle cx="8" cy="8" r="7"/><ellipse cx="8" cy="8" rx="3" ry="7"/><path d="M1 8h14"/>
          </svg>
        </button>
      </div>
      <div class="power-wrap" id="home-power-wrap" data-state="idle">
        <span class="power-halo" aria-hidden="true"></span>
        <svg class="power-spinner" viewBox="0 0 88 88" aria-hidden="true">
          <circle class="power-spinner-arc" cx="44" cy="44" r="41" fill="none" stroke-width="2.5" />
        </svg>
        <button id="btn-power" class="power-btn" type="button" aria-label="Toggle NetShaper tunnel" aria-pressed="false">
          <svg width="26" height="26" viewBox="0 0 24 24" fill="none" aria-hidden="true">
            <path d="M12 3v8" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"/>
            <path d="M6.4 6.7a8 8 0 1 0 11.2 0" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"/>
          </svg>
        </button>
      </div>

      <div class="hero-primary" id="home-hero-primary">
        <span class="hero-status-text" id="home-status-text">Disconnected</span>
        <div class="hero-connected-row" id="home-connected-row" hidden>
          <button id="home-proxy-health-pill" class="proxy-health-pill is-slate" type="button" aria-live="polite" title="Live proxy status">
            <span class="status-dot is-slate" id="home-proxy-health-dot" aria-hidden="true"></span>
            <span id="home-proxy-health-label">Proxy · Ready</span>
            <svg id="home-proxy-reset-icon" class="proxy-reset-icon" width="11" height="11" viewBox="0 0 16 16" fill="none" aria-hidden="true" hidden>
              <path d="M13.5 8a5.5 5.5 0 1 1-1.6-3.9M13.5 2.5v2.8h-2.8" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>
            </svg>
          </button>
          <span class="meta-sep" aria-hidden="true">&middot;</span>
          <span class="hero-uptime tabular-nums num" id="home-uptime">00m 00s</span>
        </div>
      </div>

      <div class="hero-secondary" id="home-secondary">Balanced &middot; Ready</div>
    </section>

    <div class="home-split">
      <div class="tunnel-stack" data-count="3" aria-label="Tunnel workers"></div>

      <div class="metric-stack" aria-label="Live metrics">
        <div class="metric-tile">
          <span class="metric-label">Latency</span>
          <span class="metric-value tabular-nums num is-slate" id="home-metric-rtt">&mdash;</span>
        </div>
        <div class="metric-tile">
          <span class="metric-label">Pool</span>
          <span class="metric-value tabular-nums num is-slate" id="home-metric-pool">0 / 3</span>
        </div>
        <div class="metric-tile">
          <span class="metric-label">Streams</span>
          <span class="metric-value tabular-nums num is-slate" id="home-metric-streams">0 / 64</span>
        </div>
      </div>
    </div>

    <section class="glass-card home-footer" aria-label="Transfer and API usage">
      <div class="footer-transfer tabular-nums num">
        <span class="footer-tx">
          <span class="transfer-arrow" id="home-tx-arrow" aria-hidden="true">&uarr;</span>
          <span id="home-tx-text">0 B &middot; 0 B/s</span>
        </span>
        <span class="footer-rx">
          <span class="transfer-arrow" id="home-rx-arrow" aria-hidden="true">&darr;</span>
          <span id="home-rx-text">0 B &middot; 0 B/s</span>
        </span>
      </div>
      <div class="footer-api">
        <span class="footer-api-label tabular-nums num" id="home-api-label">API 0/25 &middot; 0/100</span>
        <div class="api-bar-track">
          <div class="api-bar-fill" id="home-api-fill"></div>
        </div>
      </div>
    </section>
  `;

  const timerBtn = container.querySelector('#home-timer-btn');
  const timerLabelEl = container.querySelector('#home-timer-label');
  const powerWrap = container.querySelector('#home-power-wrap');
  const powerBtn = container.querySelector('#btn-power');
  const statusTextEl = container.querySelector('#home-status-text');
  const connectedRow = container.querySelector('#home-connected-row');
  const proxyBtn = container.querySelector('#home-proxy-health-pill');
  const globe = container.querySelector('#home-sysproxy-btn');
  const proxyLabel = container.querySelector('#home-proxy-health-label');
  const dot = container.querySelector('#home-proxy-health-dot');
  const resetIcon = container.querySelector('#home-proxy-reset-icon');
  const uptimeEl = container.querySelector('#home-uptime');
  const secondaryEl = container.querySelector('#home-secondary');

  const tunnelStackEl = container.querySelector('.tunnel-stack');
  let tunnelCards = [];

  function buildTunnelCard(idx) {
    const card = document.createElement('div');
    card.className = 'glass-card tunnel-card';
    card.dataset.tunnelIdx = String(idx);

    const head = document.createElement('div');
    head.className = 'tunnel-head';

    const idWrap = document.createElement('div');
    idWrap.className = 'tunnel-id';
    const dot = document.createElement('span');
    dot.className = 'status-dot is-slate';
    dot.dataset.role = 'dot';
    const label = document.createElement('span');
    label.textContent = `Tunnel ${idx + 1}`;
    idWrap.appendChild(dot);
    idWrap.appendChild(label);

    const badge = document.createElement('span');
    badge.className = 'badge-pill is-slate';
    badge.dataset.role = 'badge';
    badge.textContent = 'OFFLINE';

    head.appendChild(idWrap);
    head.appendChild(badge);

    const meta = document.createElement('div');
    meta.className = 'tunnel-meta tabular-nums num';
    meta.dataset.role = 'meta';
    meta.textContent = '\u2014 \u00b7 0 ch';

    card.appendChild(head);
    card.appendChild(meta);

    return { card, dot, badge, meta };
  }

  function syncTunnelCardCount(rawCount) {
    const targetCount = Math.max(1, Math.min(4, Math.floor(Number(rawCount) || 3)));
    if (tunnelStackEl.dataset.count !== String(targetCount)) {
      tunnelStackEl.dataset.count = String(targetCount);
    }
    if (tunnelCards.length === targetCount) {
      return;
    }
    const frag = document.createDocumentFragment();
    const nextCards = [];
    for (let i = 0; i < targetCount; i++) {
      const slot = buildTunnelCard(i);
      nextCards.push(slot);
      frag.appendChild(slot.card);
    }
    tunnelStackEl.replaceChildren(frag);
    tunnelCards = nextCards;
  }

  syncTunnelCardCount(3);

  const rttEl = container.querySelector('#home-metric-rtt');
  const poolEl = container.querySelector('#home-metric-pool');
  const streamsEl = container.querySelector('#home-metric-streams');
  const txTextEl = container.querySelector('#home-tx-text');
  const rxArrowEl = container.querySelector('#home-rx-arrow');
  const rxTextEl = container.querySelector('#home-rx-text');
  const apiLabelEl = container.querySelector('#home-api-label');
  const apiFillEl = container.querySelector('#home-api-fill');

  let health = {};

  timerBtn.addEventListener('click', () => {
    opts.onOpenTimer?.();
  });

  powerBtn.addEventListener('click', () => {
    bridge.post('toggle_power', {});
  });

  globe.addEventListener('click', () => {
    bridge.post('set_routing', { enabled: health.desiredMode !== 'system_proxy' });
  });
  proxyBtn.addEventListener('click', () => {
    if (health.canQuickReset) bridge.post('repair_and_restart_proxy');
    else opts.onSettings?.();
  });

  function renderHealth(h) {
    health = h || {};
    const active = health.healthCode === 'active_sysproxy';
    const wanted = health.desiredMode === 'system_proxy';
    const color = health.isFault ? 'red' : active ? 'green'
      : wanted || health.canQuickReset ? 'amber' : 'blue';
    globe.setAttribute('aria-checked', String(wanted));
    globe.className = 'hero-globe' + (health.isFault ? ' is-fault' : active ? ' is-active' : wanted ? ' is-pending' : '');
    globe.title = 'System Proxy (' + (health.isFault ? 'Fault' : active ? 'Active' : wanted ? 'Waiting' : 'Off') + ')';
    globe.setAttribute('aria-label', 'Toggle ' + globe.title);
    proxyBtn.className = 'proxy-health-pill is-' + color;
    proxyBtn.title = health.canQuickReset ? 'Review and repair the proxy' : 'Open proxy settings';
    dot.className = 'status-dot is-' + color;
    const label = health.healthLabel || 'Proxy · Ready';
    if (proxyLabel.textContent !== label) proxyLabel.textContent = label;
    resetIcon.toggleAttribute('hidden', !health.canQuickReset);
  }

  return {
    update(snap) {
      if (!snap) return;

      const stateUpper = String(snap.state || 'STOPPED').toUpperCase();
      const isStopped = stateUpper === 'STOPPED';
      const isConnected = stateUpper === 'RUNNING' || stateUpper === 'DEGRADED';
      const detail = snap.statusDetail ? String(snap.statusDetail).trim() : '';
      const hasStopError = isStopped && detail.length > 0;
      const throttleWaitMs = Math.max(0, Number(snap.guardThrottleWaitMs) || 0);
      const cooldownSec = throttleWaitMs > 0 ? Math.max(1, Math.ceil(throttleWaitMs / 1000)) : 0;
      const throttleWin = snap.guardThrottleWindow ? String(snap.guardThrottleWindow).trim() : '';

      // 1. Hero Power Control & Floating Timer Pill
      const timerActive = Boolean(snap.timerActive);
      timerBtn.classList.toggle('is-armed', timerActive);
      if (timerActive) {
        const formattedTimer = formatTimerRemaining(snap.timerRemainingSec);
        timerLabelEl.textContent = formattedTimer;
        timerBtn.setAttribute('aria-label', `Auto-disconnect timer active, ${formattedTimer} remaining`);
      } else {
        timerLabelEl.textContent = 'Timer';
        timerBtn.setAttribute('aria-label', 'Auto-disconnect timer');
      }

      const powerState = resolvePowerState(stateUpper, hasStopError);
      powerWrap.dataset.state = powerState;
      powerBtn.setAttribute('aria-pressed', isConnected || powerState === 'connecting' ? 'true' : 'false');

      // Primary row
      renderHealth(snap.proxyHealth);
      if (isConnected || health.isFault || (isStopped && health.desiredMode === 'system_proxy')) {
        statusTextEl.hidden = true;
        connectedRow.hidden = false;
        uptimeEl.hidden = !isConnected;
        connectedRow.querySelector('.meta-sep').hidden = !isConnected;
        uptimeEl.textContent = formatUptime(snap.uptimeSec);
      } else {
        connectedRow.hidden = true;
        statusTextEl.hidden = false;
        if (stateUpper === 'STARTING') {
          statusTextEl.textContent = cooldownSec > 0 ? (throttleWin ? `WAF Cooldown ${cooldownSec}s (${throttleWin})` : `WAF Cooldown ${cooldownSec}s`) : 'Connecting...';
        } else if (stateUpper === 'STOPPING') {
          statusTextEl.textContent = 'Disconnecting...';
        } else if (stateUpper === 'REAUTHING') {
          statusTextEl.textContent = 'Signing In...';
        } else {
          statusTextEl.textContent = 'Disconnected';
        }
      }

      // Secondary row
      const profileLabel = String(snap.routingProfile || '').toLowerCase() === 'sticky' ? 'Sticky' : 'Balanced';
      const underlayMs = Math.round(Number(snap.underlayMs) || 0);
      secondaryEl.classList.toggle('is-red', hasStopError);
      secondaryEl.classList.toggle('is-error', hasStopError);

      if (isConnected) {
        secondaryEl.textContent = underlayMs > 0
          ? `${profileLabel} \u00b7 Direct ${underlayMs} ms`
          : `${profileLabel} \u00b7 Active`;
      } else if (stateUpper === 'STARTING') {
        secondaryEl.textContent = `${profileLabel} \u00b7 Connecting...`;
      } else if (stateUpper === 'STOPPING') {
        secondaryEl.textContent = `${profileLabel} \u00b7 Disconnecting...`;
      } else if (stateUpper === 'REAUTHING') {
        secondaryEl.textContent = `${profileLabel} \u00b7 Signing in...`;
      } else if (hasStopError) {
        secondaryEl.textContent = detail;
      } else {
        secondaryEl.textContent = `${profileLabel} \u00b7 Ready`;
      }

      // 2. Tunnel Cards (left column)
      const workers = Array.isArray(snap.workers) ? snap.workers : [];
      const total = Number(snap.totalWorkers) || workers.length || 3;
      syncTunnelCardCount(total);
      for (let i = 0; i < tunnelCards.length; i++) {
        const slot = tunnelCards[i];
        const w = workers[i] || null;
        const badge = isStopped || !w ? 'OFFLINE' : String(w.badge || 'OFFLINE').toUpperCase();
        const isActive = Boolean(isConnected && w && w.active === true);
        const isSlow = Boolean(!isStopped && w && (w.slowLaneDegraded || badge === 'SLOW'));

        slot.card.classList.toggle('is-active', isActive);
        slot.card.classList.toggle('is-degraded', isSlow);
        slot.dot.className = tunnelDotClass(badge, isStopped);
        slot.badge.className = tunnelBadgeClass(badge, isStopped);
        slot.badge.textContent = badge;

        // LIVE-BUG-01 defensive guard: never render stale RTT when disconnected/offline/starting
        const ch = isStopped ? 0 : (Number(w && w.activeStreams) || 0);
        const rttVal = Number(w && w.ewmaRttMs) || 0;
        if (isStopped || !w || badge === 'OFFLINE' || badge === 'STARTING' || rttVal <= 0) {
          slot.meta.textContent = `\u2014 \u00b7 ${ch} ch`;
        } else {
          slot.meta.textContent = `${Math.round(rttVal)} ms \u00b7 ${ch} ch`;
        }
      }

      // 2. Metric Tiles (right column)
      const healthy = isStopped ? 0 : (Number(snap.healthyWorkers) || 0);
      const avgRtt = Number(snap.avgRttMs) || 0;

      if (isStopped || !healthy || avgRtt <= 0) {
        rttEl.textContent = '\u2014';
        rttEl.className = 'metric-value tabular-nums num is-slate';
      } else {
        const ms = Math.round(avgRtt);
        rttEl.textContent = `${ms} ms`;
        rttEl.className = `metric-value tabular-nums num ${ms < 500 ? 'is-green' : 'is-amber'}`;
      }

      poolEl.textContent = `${healthy} / ${total}`;
      poolEl.className = `metric-value tabular-nums num ${
        healthy >= total && total > 0 ? 'is-green' : healthy > 0 ? 'is-amber' : 'is-slate'
      }`;

      const streams = isStopped ? 0 : (Number(snap.activeStreams) || 0);
      const maxConns = Number(snap.maxActiveConns) || 64;
      streamsEl.textContent = `${streams} / ${maxConns}`;
      streamsEl.className = `metric-value tabular-nums num ${streams > 0 ? 'is-blue' : 'is-slate'}`;

      // 3. Docked Footer (Transfer + API)
      const txBps = Number(snap.txBps) || 0;
      const rxBps = Number(snap.rxBps) || 0;
      txTextEl.textContent = `${formatBytes(snap.txBytes)} \u00b7 ${formatSpeed(txBps)}`;
      rxTextEl.textContent = `${formatBytes(snap.rxBytes)} \u00b7 ${formatSpeed(rxBps)}`;
      rxArrowEl.classList.toggle('is-green', rxBps > 0);

      const def5 = total >= 3 ? 25 : 18;
      const def1h = total >= 3 ? 100 : 80;
      const u5 = Math.max(0, Number(snap.apiUsed5m) || 0);
      const l5 = Number(snap.apiLimit5m) > 0 ? Number(snap.apiLimit5m) : def5;
      const u1h = Math.max(0, Number(snap.apiUsed1h) || 0);
      const l1h = Number(snap.apiLimit1h) > 0 ? Number(snap.apiLimit1h) : def1h;
      const p5 = l5 > 0 ? Math.min(100, Math.round((u5 / l5) * 100)) : 0;
      const p1h = l1h > 0 ? Math.min(100, Math.round((u1h / l1h) * 100)) : 0;
      const pct = cooldownSec > 0 ? 100 : Math.max(p5, p1h);

      if (cooldownSec > 0) {
        apiLabelEl.textContent = throttleWin ? `API Cooldown ${cooldownSec}s (${throttleWin})` : `API Cooldown ${cooldownSec}s`;
        apiLabelEl.className = 'footer-api-label tabular-nums num is-amber';
      } else {
        apiLabelEl.textContent = `API ${u5}/${l5} \u00b7 ${u1h}/${l1h}`;
        apiLabelEl.className = 'footer-api-label tabular-nums num';
      }

      apiFillEl.style.width = `${pct}%`;
      if (cooldownSec > 0) {
        apiFillEl.className = 'api-bar-fill is-warn';
      } else if (pct >= 85) {
        apiFillEl.className = 'api-bar-fill is-high';
      } else if (pct >= 65) {
        apiFillEl.className = 'api-bar-fill is-warn';
      } else {
        apiFillEl.className = 'api-bar-fill';
      }
    },
  };
}
