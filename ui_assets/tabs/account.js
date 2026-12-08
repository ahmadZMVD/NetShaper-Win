import { bridge } from '/bridge.js';

function resolveQuotaStatePill(rawState) {
  const state = String(rawState || '').trim();
  if (!state) return null;
  const lower = state.toLowerCase();
  if (lower === 'available') {
    return { cls: 'badge-pill is-green', label: 'Running' };
  }
  if (
    lower === 'shuttingdown' ||
    lower === 'starting' ||
    lower === 'rebuilding' ||
    lower === 'provisioning' ||
    lower === 'queued'
  ) {
    return { cls: 'badge-pill is-amber', label: state };
  }
  if (lower === 'shutdown' || lower === 'stopped') {
    return { cls: 'badge-pill is-slate', label: 'Stopped' };
  }
  return { cls: 'badge-pill is-slate', label: state };
}

function formatCompactMachine(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  const cpuMatch = s.match(/(\d+)\s*(?:-?\s*cores?|vcpus?)/i);
  const ramMatch = s.match(/(\d+(?:\.\d+)?)\s*GB(?:\s*RAM)?/i);
  if (cpuMatch && ramMatch) {
    return `${cpuMatch[1]}-core \u00b7 ${ramMatch[1]} GB`;
  }
  if (cpuMatch) {
    return `${cpuMatch[1]}-core`;
  }
  return s.replace(/\s+RAM\b/gi, '').replace(/\bvCPU\b/gi, 'core').trim();
}

export function createAccountTab(container) {
  container.innerHTML = `
    <section class="glass-card acct-card-activation" aria-label="Activation">
      <div class="acct-eyebrow">Activation</div>

      <div class="acct-user-row">
        <div class="acct-user-ident">
          <span id="acct-user-dot" class="status-dot is-slate" aria-hidden="true"></span>
          <span id="acct-github-user" class="acct-username">Not signed in</span>
        </div>
        <button id="btn-switch-account" class="btn acct-switch-btn" type="button">Switch Account</button>
      </div>

      <div class="acct-cs-block">
        <div class="acct-cs-label-row">
          <label class="acct-field-label" for="acct-cs-input">Codespace</label>
          <span id="acct-cs-lock" class="acct-lock-badge" title="Disconnect to edit" aria-label="Disconnect to edit" hidden>
            <svg width="13" height="13" viewBox="0 0 16 16" fill="none" aria-hidden="true">
              <rect x="3" y="7" width="10" height="7" rx="2" stroke="currentColor" stroke-width="1.5"/>
              <path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>
            </svg>
          </span>
        </div>
        <div class="acct-cs-row">
          <input id="acct-cs-input" class="text-input mono acct-cs-input" type="text" placeholder="Auto-select active codespace" autocomplete="off" spellcheck="false" aria-label="Codespace name">
          <button id="btn-apply-codespace" class="btn btn-primary acct-apply-btn" type="button">Apply</button>
        </div>
      </div>
    </section>

    <section class="glass-card acct-card-prefs" aria-label="Preferences">
      <div class="acct-eyebrow">Preferences</div>

      <div class="acct-pref-row">
        <span class="acct-pref-label">Traffic Mode</span>
        <div class="segmented acct-seg" role="radiogroup" aria-label="Traffic Mode" id="seg-routing-profile" style="--seg-count: 2; --seg-index: 0;">
          <span class="seg-thumb" aria-hidden="true"></span>
          <button class="seg-btn is-selected" type="button" role="radio" aria-checked="true" data-profile="balanced" data-idx="0">Balanced</button>
          <button class="seg-btn" type="button" role="radio" aria-checked="false" data-profile="sticky" data-idx="1">Sticky</button>
        </div>
      </div>

      <div id="acct-traffic-viz" class="traffic-viz" data-mode="balanced" aria-live="polite">
        <svg class="traffic-viz-svg" width="142" height="28" viewBox="0 0 142 28" fill="none" aria-hidden="true">
          <defs>
            <clipPath id="tv-clip">
              <rect x="2" y="2" width="138" height="24" rx="4"/>
            </clipPath>
          </defs>
          <g clip-path="url(#tv-clip)">
            <line class="tv-rail tv-rail-1" x1="6" y1="9" x2="136" y2="9" stroke-width="2" stroke-linecap="round"/>
            <line class="tv-rail tv-rail-2" x1="6" y1="19" x2="136" y2="19" stroke-width="2" stroke-linecap="round"/>
            <rect class="tv-pulse tv-pulse-1a" x="0" y="7.5" width="16" height="3" rx="1.5"/>
            <rect class="tv-pulse tv-pulse-1b" x="0" y="7.5" width="12" height="3" rx="1.5"/>
            <rect class="tv-pulse tv-pulse-2a" x="0" y="17.5" width="16" height="3" rx="1.5"/>
            <rect class="tv-pulse tv-pulse-2b" x="0" y="17.5" width="12" height="3" rx="1.5"/>
            <circle class="tv-anchor-ring" cx="128" cy="9" r="4" fill="none" stroke-width="1.6"/>
          </g>
        </svg>
        <span id="acct-traffic-caption" class="traffic-viz-caption">Dual-lane &middot; Higher speed</span>
      </div>

      <div class="acct-divider" role="separator"></div>

      <div class="acct-pref-row">
        <span class="acct-pref-label">On Disconnect</span>
        <div class="segmented acct-seg" role="radiogroup" aria-label="On Disconnect" id="seg-stop-policy" style="--seg-count: 3; --seg-index: 0;">
          <span class="seg-thumb" aria-hidden="true"></span>
          <button class="seg-btn is-selected" type="button" role="radio" aria-checked="true" data-policy="ask" data-idx="0">Ask</button>
          <button class="seg-btn" type="button" role="radio" aria-checked="false" data-policy="stop" data-idx="1">Stop</button>
          <button class="seg-btn" type="button" role="radio" aria-checked="false" data-policy="keep" data-idx="2">Keep</button>
        </div>
      </div>

      <button id="btn-stop-server" class="btn btn-danger acct-stop-btn" type="button">Stop Server</button>
    </section>

    <section class="glass-card acct-card-quota" aria-label="Codespace Quota">
      <div class="acct-quota-row">
        <div class="acct-quota-left">
          <span id="acct-quota-idle" class="acct-quota-idle">Server status</span>
          <span id="quota-state-pill" class="badge-pill" hidden></span>
          <span id="quota-machine" class="acct-quota-machine tabular-nums num" hidden></span>
        </div>
        <button id="btn-check-quota" class="btn btn-sm acct-quota-btn" type="button">Check Quota</button>
      </div>
      <div id="acct-quota-detail" class="acct-quota-detail tabular-nums num" hidden></div>
    </section>
  `;

  const userDotEl = container.querySelector('#acct-user-dot');
  const userEl = container.querySelector('#acct-github-user');
  const switchBtn = container.querySelector('#btn-switch-account');
  const csInput = container.querySelector('#acct-cs-input');
  const csLock = container.querySelector('#acct-cs-lock');
  const csApplyBtn = container.querySelector('#btn-apply-codespace');
  const routingGroup = container.querySelector('#seg-routing-profile');
  const trafficViz = container.querySelector('#acct-traffic-viz');
  const trafficCaption = container.querySelector('#acct-traffic-caption');
  const stopPolicyGroup = container.querySelector('#seg-stop-policy');
  const stopServerBtn = container.querySelector('#btn-stop-server');
  const quotaBtn = container.querySelector('#btn-check-quota');
  const quotaIdleEl = container.querySelector('#acct-quota-idle');
  const quotaStatePill = container.querySelector('#quota-state-pill');
  const quotaMachineEl = container.querySelector('#quota-machine');
  const quotaDetailEl = container.querySelector('#acct-quota-detail');

  let lastServerCodespace = '';
  let inputDirty = false;

  function setActiveSegment(groupEl, attr, value) {
    const norm = String(value || '').toLowerCase();
    let activeIdx = 0;
    const buttons = groupEl.querySelectorAll('.seg-btn');
    buttons.forEach((btn, i) => {
      const match = btn.getAttribute(attr) === norm;
      if (match) activeIdx = i;
      btn.classList.toggle('is-selected', match);
      btn.setAttribute('aria-checked', match ? 'true' : 'false');
    });
    groupEl.style.setProperty('--seg-index', String(activeIdx));
  }

  function applyTrafficMode(profile) {
    const mode = String(profile || '').toLowerCase() === 'sticky' ? 'sticky' : 'balanced';
    setActiveSegment(routingGroup, 'data-profile', mode);
    trafficViz.dataset.mode = mode;
    trafficCaption.textContent = mode === 'sticky'
      ? 'Single-lane \u00b7 Max stability'
      : 'Dual-lane \u00b7 Higher speed';
  }

  function submitCodespace() {
    if (csInput.disabled) return;
    const nextName = csInput.value.trim();
    inputDirty = false;
    bridge.post('set_codespace', { name: nextName });
  }

  switchBtn.addEventListener('click', () => {
    bridge.post('switch_account');
  });

  csInput.addEventListener('input', () => {
    inputDirty = csInput.value.trim() !== lastServerCodespace.trim();
  });

  csApplyBtn.addEventListener('click', submitCodespace);

  csInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      submitCodespace();
    }
  });

  routingGroup.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-profile]');
    if (!btn) return;
    const profile = btn.getAttribute('data-profile');
    applyTrafficMode(profile);
    bridge.post('set_routing_profile', { profile });
  });

  stopPolicyGroup.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-policy]');
    if (!btn) return;
    const policy = btn.getAttribute('data-policy');
    setActiveSegment(stopPolicyGroup, 'data-policy', policy);
    bridge.post('set_stop_policy', { policy });
  });

  stopServerBtn.addEventListener('click', () => {
    if (stopServerBtn.disabled) return;
    bridge.post('stop_server');
  });

  quotaBtn.addEventListener('click', () => {
    if (quotaBtn.disabled) return;
    bridge.post('check_quota');
  });

  return {
    update(snap) {
      if (!snap) return;

      const stateUpper = String(snap.state || 'STOPPED').toUpperCase();
      const isReauthing = stateUpper === 'REAUTHING' || Boolean(snap.reauthing);

      const user = snap.githubUser ? String(snap.githubUser).replace(/^@/, '').trim() : '';
      userEl.textContent = user ? `@${user}` : 'Not signed in';
      userDotEl.className = isReauthing
        ? 'status-dot is-amber'
        : user
          ? 'status-dot is-green'
          : 'status-dot is-slate';

      switchBtn.disabled = isReauthing;
      switchBtn.textContent = isReauthing ? 'Signing in\u2026' : 'Switch Account';

      const canEdit = snap.canEditCodespace !== false;
      csInput.disabled = !canEdit;
      csApplyBtn.disabled = !canEdit;
      csLock.hidden = canEdit;
      csLock.classList.toggle('is-visible', !canEdit);

      const incomingCs = snap.codespaceName != null ? String(snap.codespaceName) : '';
      const serverChanged = incomingCs !== lastServerCodespace;
      if (serverChanged) {
        lastServerCodespace = incomingCs;
        if (document.activeElement !== csInput) {
          csInput.value = incomingCs;
          inputDirty = false;
        }
      } else if (document.activeElement !== csInput && (!inputDirty || !canEdit)) {
        if (csInput.value !== incomingCs) {
          csInput.value = incomingCs;
        }
        if (!canEdit) inputDirty = false;
      }

      applyTrafficMode(snap.routingProfile || 'balanced');
      setActiveSegment(stopPolicyGroup, 'data-policy', snap.stopPolicy || 'ask');

      const quotaStateLower = String(snap.quotaCodespaceState || '').trim().toLowerCase();
      const remoteKnownStopped =
        (quotaStateLower === 'shutdown' || quotaStateLower === 'stopped') &&
        stateUpper === 'STOPPED';
      const isStoppingServer = stateUpper === 'STOPPING' || Boolean(snap.stoppingCodespace);
      const hasCs = incomingCs.trim().length > 0;
      const canStopRemote =
        !isStoppingServer &&
        !isReauthing &&
        !remoteKnownStopped &&
        (stateUpper !== 'STOPPED' || hasCs || Boolean(user));

      stopServerBtn.disabled = !canStopRemote;
      stopServerBtn.textContent = isStoppingServer ? 'Stopping Server\u2026' : 'Stop Server';

      const loading = Boolean(snap.quotaBusy || snap.quotaLoading || snap.quotaChecking);
      quotaBtn.disabled = loading;
      quotaBtn.textContent = loading ? 'Checking\u2026' : 'Check Quota';

      const errText = snap.quotaError ? String(snap.quotaError).trim() : '';
      const pill = resolveQuotaStatePill(snap.quotaCodespaceState);
      const machine = formatCompactMachine(snap.quotaMachine);
      const hoursText = snap.quotaHoursText ? String(snap.quotaHoursText).trim() : '';

      if (loading) {
        quotaIdleEl.textContent = 'Checking\u2026';
        quotaIdleEl.hidden = false;
        quotaStatePill.hidden = true;
        quotaMachineEl.hidden = true;
        quotaDetailEl.hidden = true;
      } else {
        const hasStatus = Boolean(pill || machine);
        if (hasStatus) {
          quotaIdleEl.hidden = true;
          if (pill) {
            quotaStatePill.className = pill.cls;
            quotaStatePill.textContent = pill.label;
            quotaStatePill.hidden = false;
          } else {
            quotaStatePill.hidden = true;
          }
          if (machine) {
            quotaMachineEl.textContent = machine;
            quotaMachineEl.hidden = false;
          } else {
            quotaMachineEl.hidden = true;
          }
        } else {
          quotaIdleEl.textContent = 'Server status';
          quotaIdleEl.hidden = false;
          quotaStatePill.hidden = true;
          quotaMachineEl.hidden = true;
        }

        if (errText) {
          quotaDetailEl.textContent = errText;
          quotaDetailEl.className = 'acct-quota-detail is-red';
          quotaDetailEl.hidden = false;
        } else if (hoursText) {
          quotaDetailEl.textContent = hoursText;
          quotaDetailEl.className = 'acct-quota-detail tabular-nums num';
          quotaDetailEl.hidden = false;
        } else {
          quotaDetailEl.textContent = '';
          quotaDetailEl.hidden = true;
        }
      }
    },
  };
}
