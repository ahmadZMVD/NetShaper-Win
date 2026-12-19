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
    <section class="glass-card acct-card-activation" aria-label="GitHub Account">
      <div class="acct-eyebrow">GitHub Account</div>

      <div class="acct-user-row">
        <div class="acct-user-ident">
          <span id="acct-user-dot" class="status-dot is-slate" aria-hidden="true"></span>
          <span id="acct-github-user" class="acct-username">Not signed in</span>
        </div>
        <button id="btn-switch-account" class="btn acct-switch-btn" type="button">Switch Account</button>
      </div>

      <div id="acct-device" hidden>
        <div id="signin-step" role="status" aria-live="polite"></div>
        <div id="signin-code-row" hidden>
          <code class="mono" id="signin-code"></code>
          <button class="btn btn-sm" id="copy-code" type="button">Copy Code</button>
          <button class="btn btn-sm" id="auth-browser" type="button">Open Browser</button>
        </div>
        <button type="button" class="btn btn-sm" id="cancel-signin">Cancel Sign-In</button>
      </div>
      <div id="acct-path" hidden></div>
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

    <section class="glass-card transport-card routing-card" aria-label="System Proxy and routing">
      <div class="acct-eyebrow">System Proxy</div>
      <div class="transport-row">
        <div>Auto System Proxy<p>No Admin · Browsers &amp; desktop apps</p></div>
        <button type="button" id="sw-sys-proxy" class="transport-switch" role="switch" aria-label="Auto System Proxy" aria-checked="false"><span class="transport-switch-thumb" aria-hidden="true"></span></button>
      </div>
      <div class="transport-row">
        <div>Bypass Iran &amp; LAN<p>Direct for .ir, banks &amp; local network</p></div>
        <button type="button" id="sw-bypass-iran" class="transport-switch" role="switch" aria-label="Bypass Iran and LAN" aria-checked="true"><span class="transport-switch-thumb" aria-hidden="true"></span></button>
      </div>
      <details class="route-options">
        <summary>Custom Bypass &amp; Endpoints</summary>
        <label class="acct-field-label" for="bypass-list">Custom Bypass Domains</label>
        <div class="transport-editor">
          <textarea class="text-input mono transport-input" id="bypass-list" placeholder="example.org, 10.8.0.0/16" rows="2" spellcheck="false"></textarea>
          <button type="button" class="btn" id="bypass-save">Save</button>
        </div>
        <p>Use commas or new lines. LAN stays direct even when Iran bypass is off.</p>
        <div class="endpoint-row">
          <span>Local Endpoints</span>
          <button type="button" class="btn btn-sm mono" id="copy-socks">SOCKS5 :1080</button>
          <button type="button" class="btn btn-sm mono" id="copy-http">HTTP :1084</button>
        </div>
        <button type="button" class="btn" id="repair-system">Repair Windows Proxy</button>
      </details>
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
        <svg class="traffic-viz-svg" width="142" height="32" viewBox="0 0 142 32" fill="none" aria-hidden="true">
          <defs>
            <clipPath id="tv-clip">
              <rect x="2" y="2" width="138" height="28" rx="4"/>
            </clipPath>
          </defs>
          <g clip-path="url(#tv-clip)">
            <line class="tv-rail tv-rail-1" x1="6" y1="7" x2="136" y2="7" stroke-width="2" stroke-linecap="round"/>
            <line class="tv-rail tv-rail-2" x1="6" y1="16" x2="136" y2="16" stroke-width="2" stroke-linecap="round"/>
            <line class="tv-rail tv-rail-3" x1="6" y1="25" x2="136" y2="25" stroke-width="2" stroke-linecap="round"/>
            <rect class="tv-pulse tv-pulse-1a" x="0" y="5.5" width="16" height="3" rx="1.5"/>
            <rect class="tv-pulse tv-pulse-1b" x="0" y="5.5" width="12" height="3" rx="1.5"/>
            <rect class="tv-pulse tv-pulse-2a" x="0" y="14.5" width="16" height="3" rx="1.5"/>
            <rect class="tv-pulse tv-pulse-2b" x="0" y="14.5" width="12" height="3" rx="1.5"/>
            <rect class="tv-pulse tv-pulse-3a" x="0" y="23.5" width="16" height="3" rx="1.5"/>
            <rect class="tv-pulse tv-pulse-3b" x="0" y="23.5" width="12" height="3" rx="1.5"/>
            <circle class="tv-anchor-ring" cx="128" cy="16" r="4" fill="none" stroke-width="1.6"/>
          </g>
        </svg>
        <span id="acct-traffic-caption" class="traffic-viz-caption">Tri-lane · Higher speed</span>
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
      <div class="acct-quota-row">
        <div class="acct-quota-left">
          <span id="acct-quota-idle" class="acct-quota-idle">Server status</span>
          <span id="quota-state-pill" class="badge-pill" hidden></span>
          <span id="quota-machine" class="acct-quota-machine tabular-nums num" hidden></span>
        </div>
        <button id="btn-check-quota" class="btn acct-quota-btn" type="button">Check Quota</button>
      </div>
      <div id="acct-quota-detail" class="acct-quota-detail tabular-nums num" hidden></div>
    </section>

    <details class="glass-card acct-card transport-card" id="card-transport-settings">
      <summary class="transport-summary">
        <span>Transport &amp; Cellular Survival</span>
        <span id="transport-summary-pill" class="transport-pill">Default</span>
      </summary>
      <div class="transport-preset-bar">
        <button type="button" id="btn-preset-cellular" class="btn acct-btn-primary">Iran Cellular Preset</button>
        <button type="button" id="btn-reset-transport" class="btn acct-btn-ghost">Reset Defaults</button>
      </div>
      <div id="transport-restart-banner" class="transport-badge-restart" role="status" hidden>Changes apply on next connect</div>
      <h3 class="acct-eyebrow">Core survival</h3>
      <p>Enable Managed Transport for the full cellular profile, including TLS framing, DNS, flow control and region scoring.</p>
      <div class="transport-row">
        <div>Managed Transport<p id="hint-managedTransport">Route GitHub API and relay connections through the local bridge.</p></div>
        <button type="button" class="transport-switch" role="switch" aria-checked="false" data-transport-key="managedTransport" aria-label="Managed Transport" aria-describedby="hint-managedTransport"><span class="transport-switch-thumb" aria-hidden="true"></span></button>
      </div>
      <div class="transport-row">
        <div>Compat TLS Framing<p id="hint-compatTls">Split the first TLS handshake record on restrictive mobile networks.</p></div>
        <button type="button" class="transport-switch" role="switch" aria-checked="false" data-transport-key="compatTls" aria-label="Compat TLS Framing" aria-describedby="hint-compatTls"><span class="transport-switch-thumb" aria-hidden="true"></span></button>
      </div>
      <div class="transport-row">
        <div>DoH Resolver Pool<p id="hint-resolverPool">Use several direct-IP DNS-over-HTTPS providers for failover.</p></div>
        <button type="button" class="transport-switch" role="switch" aria-checked="false" data-transport-key="resolverPool" aria-label="DoH Resolver Pool" aria-describedby="hint-resolverPool"><span class="transport-switch-thumb" aria-hidden="true"></span></button>
      </div>
      <div class="transport-row">
        <div>Adaptive Flow Budget<p id="hint-flowAdapt">Limit control traffic during congestion while protecting data workers.</p></div>
        <button type="button" class="transport-switch" role="switch" aria-checked="false" data-transport-key="flowAdapt" aria-label="Adaptive Flow Budget" aria-describedby="hint-flowAdapt"><span class="transport-switch-thumb" aria-hidden="true"></span></button>
      </div>
      <div class="transport-row">
        <div>Health Confirmation<p id="hint-healthConfirm">Require a second signal before replacing a slow worker.</p></div>
        <button type="button" class="transport-switch" role="switch" aria-checked="false" data-transport-key="healthConfirm" aria-label="Health Confirmation" aria-describedby="hint-healthConfirm"><span class="transport-switch-thumb" aria-hidden="true"></span></button>
      </div>
      <h3 class="acct-eyebrow">Advanced options</h3>
      <div class="transport-row">
        <div>Region Scoring<p id="hint-regionScore">Rank equivalent endpoints for new connections.</p></div>
        <button type="button" class="transport-switch" role="switch" aria-checked="false" data-transport-key="regionScore" aria-label="Region Scoring" aria-describedby="hint-regionScore"><span class="transport-switch-thumb" aria-hidden="true"></span></button>
      </div>
      <div class="transport-row">
        <div>Adaptive Upload Pacing<p id="hint-paceUpload">Pace congested uploads using a moving estimate of uplink speed.</p></div>
        <button type="button" class="transport-switch" role="switch" aria-checked="false" data-transport-key="paceUpload" aria-label="Adaptive Upload Pacing" aria-describedby="hint-paceUpload"><span class="transport-switch-thumb" aria-hidden="true"></span></button>
      </div>
      <div class="transport-row">
        <div>Diagnostic Telemetry<p id="hint-diagnosticDetail">Include approved transport counters in periodic telemetry.</p></div>
        <button type="button" class="transport-switch" role="switch" aria-checked="false" data-transport-key="diagnosticDetail" aria-label="Diagnostic Telemetry" aria-describedby="hint-diagnosticDetail"><span class="transport-switch-thumb" aria-hidden="true"></span></button>
      </div>
      <label for="input-doh-endpoints">Custom DoH Endpoints</label>
      <div class="transport-editor">
        <input id="input-doh-endpoints" class="text-input mono transport-input" type="text" autocomplete="off" spellcheck="false" placeholder="1.1.1.1=cloudflare-dns.com, 9.9.9.9=dns.quad9.net" aria-describedby="transport-doh-hint transport-error">
        <button type="button" id="btn-save-doh" class="btn acct-btn-secondary">Save</button>
      </div>
      <p id="transport-doh-hint">Enter up to eight public IP or IP=hostname entries separated by commas. Leave blank for built-in providers. If encrypted DNS fails, direct and system DNS can expose queried names.</p>
      <div id="transport-error" class="transport-error" role="alert" hidden></div>
    </details>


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

  const card = container.querySelector('#card-transport-settings');
  const switches = [...card.querySelectorAll('[data-transport-key]')];
  const dohInput = card.querySelector('#input-doh-endpoints');
  const error = card.querySelector('#transport-error');
  const pill = card.querySelector('#transport-summary-pill');
  const restart = card.querySelector('#transport-restart-banner');
  let settings = null;
  let draft = false;
  let pending = '';
  let submitted = '';

  function renderTransport(snap) {
    const ts = snap.transportSettings;
    if (!ts) return;
    settings = ts;
    const enabled = switches.filter(btn => ts[btn.dataset.transportKey]);
    const active = enabled.length + Number(Boolean(ts.dohEndpoints));
    const preset = enabled.length === 5 && switches.slice(0, 5).every(btn => ts[btn.dataset.transportKey]);
    pill.textContent = !active ? 'Default' : preset ? 'Cellular Preset' : `Custom (${active} active)`;
    restart.hidden = !snap.transportRestartRequired;
    for (const btn of switches) {
      btn.setAttribute('aria-checked', String(Boolean(ts[btn.dataset.transportKey])));
    }
    if (!draft && document.activeElement !== dohInput) dohInput.value = ts.dohEndpoints || '';
  }

  function submitTransport(action, payload, kind) {
    if (!settings || pending) return;
    pending = kind;
    submitted = dohInput.value;
    card.setAttribute('aria-busy', 'true');
    bridge.post(action, payload);
  }

  bridge.on('transport_settings_result', msg => {
    error.textContent = msg.error || '';
    error.hidden = !msg.error;
    dohInput.setAttribute('aria-invalid', String(Boolean(msg.error && pending === 'save')));
    if (!msg.error && (pending === 'save' || pending === 'reset') && submitted === dohInput.value) {
      draft = false;
      if (document.activeElement !== dohInput) dohInput.value = settings.dohEndpoints || '';
    }
    pending = '';
    card.removeAttribute('aria-busy');
    if (msg.error) error.scrollIntoView({ block: 'nearest' });
  });

  // A hidden WebView may suspend before it receives the acknowledgement.
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) {
      pending = '';
      card.removeAttribute('aria-busy');
    }
  });
  for (const btn of switches) {
    btn.addEventListener('click', () => {
      if (!settings) return;
      const key = btn.dataset.transportKey;
      submitTransport('set_transport_settings', { ...settings, [key]: !settings[key] }, 'toggle');
    });
  }
  card.querySelector('#btn-preset-cellular').addEventListener('click', () => {
    submitTransport('apply_cellular_preset', {}, 'preset');
  });
  card.querySelector('#btn-reset-transport').addEventListener('click', () => {
    submitTransport('reset_transport_settings', {}, 'reset');
  });
  function saveDoH() {
    // Validate the original byte length and control characters before trimming in Go.
    submitTransport('set_transport_settings', { ...settings, dohEndpoints: dohInput.value }, 'save');
  }
  dohInput.addEventListener('input', () => { draft = true; });
  dohInput.addEventListener('keydown', e => {
    if (e.key === 'Enter' && !e.isComposing) {
      e.preventDefault();
      saveDoH();
    }
  });
  card.querySelector('#btn-save-doh').addEventListener('click', saveDoH);

  const byId = id => container.querySelector('#' + id);
  const bypass = byId('bypass-list');
  let bypassDirty = false;
  let lastSubmission;
  let routes = {};
  function renderRoutes(snap) {
    routes = snap.proxyHealth || {};
    byId('sw-sys-proxy').setAttribute('aria-checked', String(routes.desiredMode === 'system_proxy'));
    byId('sw-bypass-iran').setAttribute('aria-checked', String(routes.bypassIranLan !== false));
    for (const [id, label, addr] of [
      ['copy-socks', 'SOCKS5', routes.socksAddr || '127.0.0.1:1080'],
      ['copy-http', 'HTTP', routes.httpAddr || '127.0.0.1:1084'],
    ]) {
      const btn = byId(id);
      btn.title = 'Copy ' + addr;
      btn.dataset.addr = addr;
      btn.textContent = label + ' :' + addr.split(':').pop();
    }
    if (!bypassDirty && document.activeElement !== bypass) bypass.value = snap.customBypass || '';
  }
  byId('sw-sys-proxy').onclick = () => bridge.post('set_routing', { enabled: routes.desiredMode !== 'system_proxy' });
  byId('sw-bypass-iran').onclick = () => bridge.post('set_routing', { iran: routes.bypassIranLan === false });
  byId('repair-system').onclick = () => bridge.post('repair_system_proxy');
  bypass.oninput = () => { bypassDirty = true; };
  byId('bypass-save').onclick = () => {
    lastSubmission = bypass.value;
    bridge.post('set_routing', { custom: lastSubmission });
  };
  bridge.on('routing_saved', () => {
    if (lastSubmission === bypass.value) bypassDirty = false;
  });
  for (const id of ['copy-socks', 'copy-http']) {
    byId(id).onclick = () => bridge.post('copy_text', { text: byId(id).dataset.addr });
  }
  byId('copy-code').onclick = () => bridge.post('copy_auth_code');
  byId('auth-browser').onclick = () => bridge.post('open_auth_browser');
  byId('cancel-signin').onclick = () => bridge.post('cancel_switch_account');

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
      ? 'Single-lane · Max stability'
      : 'Tri-lane · Higher speed';
  }

  function submitCodespace() {
    if (csInput.disabled) return;
    const nextName = csInput.value.trim();
    inputDirty = true;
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
      renderTransport(snap);
      csInput.placeholder = snap.hasCodespace ? 'Saved Codespace (enter a new name to replace)' : 'Enter a Codespace name';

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
      lastServerCodespace = incomingCs;
      if (csInput.value.trim() === incomingCs) inputDirty = false;
      if (!inputDirty && document.activeElement !== csInput && csInput.value !== incomingCs) {
        csInput.value = incomingCs;
      }
      renderRoutes(snap);
      const phase = snap.reauthPhase || 'starting';
      const code = snap.deviceCode || '';
      const busy = isReauthing || ['starting','awaiting_code','awaiting_browser','verifying'].includes(snap.reauthPhase);
      const labels = {
        starting: 'Preparing secure GitHub sign-in…',
        awaiting_code: 'Requesting a one-time sign-in code…',
        awaiting_browser: snap.deviceCodeCopied ? 'Code copied! Paste it in your browser.' : 'Enter this code at github.com/login/device.',
        verifying: 'Verifying account and permissions…',
        error: snap.authError || 'Sign-in failed. Please retry.',
      };
      byId('acct-device').hidden = !busy && phase !== 'error';
      byId('acct-device').dataset.phase = phase;
      const step = labels[phase] || '';
      if (byId('signin-step').textContent !== step) byId('signin-step').textContent = step;
      byId('signin-code-row').hidden = !busy || !code;
      byId('signin-code').textContent = busy ? code : '';
      byId('cancel-signin').hidden = !busy;
      switchBtn.disabled = busy;
      if (phase === 'error') switchBtn.textContent = 'Retry Sign-In';
      const path = container.querySelector('#acct-path');
      path.hidden = !snap.transportStatus;
      path.textContent = snap.transportStatus || '';

      applyTrafficMode(snap.routingProfile || 'balanced');
      setActiveSegment(stopPolicyGroup, 'data-policy', snap.stopPolicy || 'ask');

      const quotaStateLower = String(snap.quotaCodespaceState || '').trim().toLowerCase();
      const remoteKnownStopped =
        (quotaStateLower === 'shutdown' || quotaStateLower === 'stopped') &&
        stateUpper === 'STOPPED';
      const isStoppingServer = stateUpper === 'STOPPING' || Boolean(snap.stoppingCodespace);
      const hasCs = snap.hasCodespace || incomingCs.trim().length > 0;
      const canStopRemote =
        !isStoppingServer &&
        !isReauthing &&
        !remoteKnownStopped &&
        (stateUpper !== 'STOPPED' || hasCs || Boolean(user));

      stopServerBtn.disabled = !canStopRemote;
      stopServerBtn.textContent = isStoppingServer ? 'Stopping Server\u2026' : 'Stop Server';

      const loading = Boolean(snap.quotaBusy || snap.quotaLoading || snap.quotaChecking);
      quotaBtn.disabled = loading || busy;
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
