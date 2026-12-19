let hostEl = null;
let onKeyHandler = null;
let previouslyFocused = null;
let closeCleanupTimer = null;
let activeOverlay = 'none'; // 'none' | 'help' | 'disconnect' | 'timer'
let disconnectState = null;
let timerState = null;

function ensureHost() {
  if (!hostEl) {
    hostEl = document.getElementById('sheet-host');
  }
  return hostEl;
}

function clearPendingCleanup() {
  if (closeCleanupTimer !== null) {
    window.clearTimeout(closeCleanupTimer);
    closeCleanupTimer = null;
  }
}

function detachKeyHandler() {
  if (onKeyHandler) {
    window.removeEventListener('keydown', onKeyHandler);
    onKeyHandler = null;
  }
}

function restorePreviousFocus() {
  const restore = previouslyFocused;
  previouslyFocused = null;
  if (restore && typeof restore.focus === 'function') {
    restore.focus();
  }
}

function resetHostImmediate() {
  clearPendingCleanup();
  detachKeyHandler();
  const host = ensureHost();
  if (host) {
    host.onclick = null;
    host.classList.remove('is-open', 'is-drawer');
    host.setAttribute('aria-hidden', 'true');
    host.innerHTML = '';
  }
}

export function isSheetOpen() {
  const host = ensureHost();
  return Boolean(activeOverlay !== 'none' || disconnectState || timerState || (host && host.classList.contains('is-open')));
}

export function isDisconnectSheetOpen() {
  return activeOverlay === 'disconnect' && Boolean(disconnectState);
}

export function isTimerSheetOpen() {
  return activeOverlay === 'timer' && Boolean(timerState);
}

export function closeDisconnectSheet(notifyCancel = false) {
  const state = disconnectState;
  if (!state) return;

  disconnectState = null;
  if (activeOverlay === 'disconnect') {
    activeOverlay = 'none';
  }
  detachKeyHandler();

  const host = ensureHost();
  if (host) {
    host.onclick = null;
    host.classList.remove('is-open');
    host.setAttribute('aria-hidden', 'true');
    clearPendingCleanup();
    closeCleanupTimer = window.setTimeout(() => {
      closeCleanupTimer = null;
      if (activeOverlay === 'none' && !disconnectState && !timerState && !host.classList.contains('is-open')) {
        host.classList.remove('is-drawer');
        host.innerHTML = '';
        restorePreviousFocus();
      }
    }, 340);
  } else {
    restorePreviousFocus();
  }

  if (notifyCancel && !state.settled) {
    state.settled = true;
    if (typeof state.onCancel === 'function') {
      state.onCancel();
    }
  }
}

export function closeTimerSheet(notifyDismiss = false) {
  const state = timerState;
  if (!state) return;

  timerState = null;
  if (activeOverlay === 'timer') {
    activeOverlay = 'none';
  }
  detachKeyHandler();

  const host = ensureHost();
  if (host) {
    host.onclick = null;
    host.classList.remove('is-open');
    host.setAttribute('aria-hidden', 'true');
    clearPendingCleanup();
    closeCleanupTimer = window.setTimeout(() => {
      closeCleanupTimer = null;
      if (activeOverlay === 'none' && !disconnectState && !timerState && !host.classList.contains('is-open')) {
        host.classList.remove('is-drawer');
        host.innerHTML = '';
        restorePreviousFocus();
      }
    }, 340);
  } else {
    restorePreviousFocus();
  }

  if (notifyDismiss && !state.settled) {
    state.settled = true;
    if (typeof state.onDismiss === 'function') {
      state.onDismiss();
    }
  }
}

export function openDisconnectSheet({ intent = 'disconnect', codespaceName = '', onConfirm, onCancel } = {}) {
  const normIntent = intent === 'exit' ? 'exit' : 'disconnect';

  // Idempotent & smooth intent upgrade without stacking or resetting animation
  if (activeOverlay === 'disconnect' && disconnectState) {
    if (disconnectState.intent === 'disconnect' && normIntent === 'exit') {
      disconnectState.intent = 'exit';
      disconnectState.titleEl.textContent = 'Disconnect & Exit?';
      if (typeof onConfirm === 'function') disconnectState.onConfirm = onConfirm;
      if (typeof onCancel === 'function') disconnectState.onCancel = onCancel;
    }
    return;
  }

  // Single-overlay mutual exclusion: preempt timer or help overlay cleanly
  if (activeOverlay === 'timer' || timerState) {
    const prevTimer = timerState;
    timerState = null;
    activeOverlay = 'none';
    resetHostImmediate();
    if (prevTimer && !prevTimer.settled) {
      prevTimer.settled = true;
      if (typeof prevTimer.onDismiss === 'function') {
        prevTimer.onDismiss();
      }
    }
  } else if (activeOverlay === 'help') {
    activeOverlay = 'none';
    resetHostImmediate();
  }

  const host = ensureHost();
  if (!host) return;

  clearPendingCleanup();
  detachKeyHandler();
  if (!previouslyFocused) {
    previouslyFocused = document.activeElement;
  }

  host.innerHTML = '';
  host.classList.remove('is-open');
  host.classList.add('is-drawer');
  host.setAttribute('aria-hidden', 'false');

  const drawer = document.createElement('div');
  drawer.className = 'sheet-drawer';
  drawer.setAttribute('role', 'dialog');
  drawer.setAttribute('aria-modal', 'true');
  drawer.setAttribute('aria-labelledby', 'sheet-drawer-title');

  const grabber = document.createElement('div');
  grabber.className = 'sheet-grabber';
  grabber.setAttribute('aria-hidden', 'true');

  const titleEl = document.createElement('h2');
  titleEl.id = 'sheet-drawer-title';
  titleEl.className = 'sheet-drawer-title';
  titleEl.textContent = normIntent === 'exit' ? 'Disconnect & Exit?' : 'Stop Codespace?';

  const subEl = document.createElement('p');
  subEl.className = 'sheet-drawer-sub';
  subEl.textContent = 'Stop the remote server to save GitHub core-hours, or keep it warm for instant reconnect.';

  drawer.append(grabber, titleEl, subEl);

  const trimmedName = String(codespaceName || '').trim();
  if (trimmedName) {
    const tagEl = document.createElement('div');
    tagEl.className = 'sheet-codespace-tag';
    tagEl.textContent = trimmedName;
    drawer.appendChild(tagEl);
  }

  const stopBtn = document.createElement('button');
  stopBtn.type = 'button';
  stopBtn.className = 'sheet-btn sheet-btn-danger';
  stopBtn.textContent = 'Stop Server';

  const keepBtn = document.createElement('button');
  keepBtn.type = 'button';
  keepBtn.className = 'sheet-btn sheet-btn-secondary';
  keepBtn.textContent = 'Keep Running';

  const rememberBtn = document.createElement('button');
  rememberBtn.type = 'button';
  rememberBtn.className = 'sheet-remember-row';
  rememberBtn.setAttribute('role', 'checkbox');
  rememberBtn.setAttribute('aria-checked', 'false');

  const checkboxBox = document.createElement('span');
  checkboxBox.className = 'apple-checkbox';
  checkboxBox.setAttribute('aria-hidden', 'true');
  checkboxBox.innerHTML = '<svg width="11" height="11" viewBox="0 0 12 12" fill="none"><path d="M2.25 6.25L4.75 8.75L9.75 3.25" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>';

  const rememberLabel = document.createElement('span');
  rememberLabel.textContent = 'Remember my choice';

  rememberBtn.append(checkboxBox, rememberLabel);

  const cancelBtn = document.createElement('button');
  cancelBtn.type = 'button';
  cancelBtn.className = 'sheet-btn-cancel';
  cancelBtn.textContent = 'Cancel';

  drawer.append(stopBtn, keepBtn, rememberBtn, cancelBtn);
  host.appendChild(drawer);

  const state = {
    intent: normIntent,
    remember: false,
    settled: false,
    titleEl,
    onConfirm,
    onCancel,
  };
  disconnectState = state;
  activeOverlay = 'disconnect';

  function submitChoice(stopCodespace) {
    if (state.settled) return;
    state.settled = true;
    stopBtn.disabled = true;
    keepBtn.disabled = true;
    rememberBtn.disabled = true;
    cancelBtn.disabled = true;

    const payload = {
      stopCodespace,
      remember: state.remember,
      intent: state.intent,
    };
    const confirmCb = state.onConfirm;

    closeDisconnectSheet(false);

    if (typeof confirmCb === 'function') {
      confirmCb(payload);
    }
  }

  stopBtn.addEventListener('click', () => submitChoice(true));
  keepBtn.addEventListener('click', () => submitChoice(false));

  rememberBtn.addEventListener('click', () => {
    if (state.settled) return;
    state.remember = !state.remember;
    rememberBtn.setAttribute('aria-checked', state.remember ? 'true' : 'false');
    rememberBtn.classList.toggle('is-checked', state.remember);
    checkboxBox.classList.toggle('is-checked', state.remember);
  });

  cancelBtn.addEventListener('click', () => {
    closeDisconnectSheet(true);
  });

  host.onclick = (e) => {
    if (e.target === host) {
      closeDisconnectSheet(true);
    }
  };

  onKeyHandler = (e) => {
    if (e.key === 'Escape' && disconnectState === state) {
      e.preventDefault();
      closeDisconnectSheet(true);
    }
  };
  window.addEventListener('keydown', onKeyHandler);

  requestAnimationFrame(() => {
    if (disconnectState !== state) return;
    host.classList.add('is-open');
    stopBtn.focus();
  });
}

const TIMER_PRESETS = [
  { label: '15m', hours: 0, mins: 15, sec: 900 },
  { label: '30m', hours: 0, mins: 30, sec: 1800 },
  { label: '1h', hours: 1, mins: 0, sec: 3600 },
  { label: '2h', hours: 2, mins: 0, sec: 7200 },
];

const TIMER_ACTIONS = [
  { value: 'stop', label: 'Stop Server' },
  { value: 'keep', label: 'Keep Running' },
  { value: 'ask', label: 'Ask' },
];

export function openTimerSheet({
  active = false,
  remainingSec = 0,
  action = 'stop',
  onConfirm,
  onCancelTimer,
  onDismiss,
} = {}) {
  // Mutual exclusion S3-EC-09: never preempt an active Disconnect confirmation sheet
  if (activeOverlay === 'disconnect' || disconnectState) {
    return;
  }

  // Idempotent when already open
  if (activeOverlay === 'timer' && timerState) {
    return;
  }

  // Cleanly close Help sheet if open
  if (activeOverlay === 'help') {
    activeOverlay = 'none';
    resetHostImmediate();
  }

  const host = ensureHost();
  if (!host) return;

  clearPendingCleanup();
  detachKeyHandler();
  if (!previouslyFocused) {
    previouslyFocused = document.activeElement;
  }

  const normAction = action === 'keep' || action === 'ask' ? action : 'stop';
  let initH = 0;
  let initM = 30;
  if (active && Number.isFinite(remainingSec) && remainingSec > 0) {
    const totalMin = Math.max(1, Math.min(1440, Math.round(remainingSec / 60)));
    initH = Math.floor(totalMin / 60);
    initM = totalMin % 60;
  }

  host.innerHTML = '';
  host.classList.remove('is-open');
  host.classList.add('is-drawer');
  host.setAttribute('aria-hidden', 'false');

  const drawer = document.createElement('div');
  drawer.className = 'sheet-drawer sheet-timer' + (active ? ' is-armed' : '');
  drawer.setAttribute('role', 'dialog');
  drawer.setAttribute('aria-modal', 'true');
  drawer.setAttribute('aria-labelledby', 'sheet-timer-title');

  const grabber = document.createElement('div');
  grabber.className = 'sheet-grabber';
  grabber.setAttribute('aria-hidden', 'true');

  const titleEl = document.createElement('h2');
  titleEl.id = 'sheet-timer-title';
  titleEl.className = 'sheet-drawer-title';
  titleEl.textContent = 'Auto-Disconnect Timer';

  const presetsRow = document.createElement('div');
  presetsRow.className = 'timer-presets';
  presetsRow.setAttribute('role', 'group');
  presetsRow.setAttribute('aria-label', 'Timer presets');

  const presetBtns = [];
  for (const preset of TIMER_PRESETS) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'timer-preset-btn';
    btn.textContent = preset.label;
    btn.setAttribute('aria-pressed', 'false');
    btn.dataset.sec = String(preset.sec);
    presetsRow.appendChild(btn);
    presetBtns.push({ btn, preset });
  }

  const customRow = document.createElement('div');
  customRow.className = 'timer-custom-row';

  const hoursInput = document.createElement('input');
  hoursInput.id = 'timer-hours-input';
  hoursInput.type = 'text';
  hoursInput.inputMode = 'numeric';
  hoursInput.maxLength = 2;
  hoursInput.autocomplete = 'off';
  hoursInput.spellcheck = false;
  hoursInput.className = 'timer-num-input tabular-nums';
  hoursInput.setAttribute('aria-label', 'Hours');
  hoursInput.value = String(initH);

  const hoursUnit = document.createElement('span');
  hoursUnit.className = 'timer-unit';
  hoursUnit.textContent = 'h';

  const minsInput = document.createElement('input');
  minsInput.id = 'timer-mins-input';
  minsInput.type = 'text';
  minsInput.inputMode = 'numeric';
  minsInput.maxLength = 2;
  minsInput.autocomplete = 'off';
  minsInput.spellcheck = false;
  minsInput.className = 'timer-num-input tabular-nums';
  minsInput.setAttribute('aria-label', 'Minutes');
  minsInput.value = String(initM);

  const minsUnit = document.createElement('span');
  minsUnit.className = 'timer-unit';
  minsUnit.textContent = 'm';

  customRow.append(hoursInput, hoursUnit, minsInput, minsUnit);

  const hintEl = document.createElement('div');
  hintEl.className = 'timer-validation-hint';
  hintEl.setAttribute('role', 'alert');
  hintEl.textContent = 'Enter 1m \u2013 24h';

  const actionBlock = document.createElement('div');
  actionBlock.className = 'timer-action-block';

  const actionLabel = document.createElement('div');
  actionLabel.className = 'timer-section-label';
  actionLabel.textContent = 'When timer ends';

  const actionSeg = document.createElement('div');
  actionSeg.className = 'timer-action-seg';
  actionSeg.setAttribute('role', 'radiogroup');
  actionSeg.setAttribute('aria-label', 'When timer ends');

  const actionBtns = [];
  for (const opt of TIMER_ACTIONS) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'timer-seg-btn';
    btn.setAttribute('role', 'radio');
    btn.setAttribute('aria-checked', opt.value === normAction ? 'true' : 'false');
    btn.classList.toggle('is-selected', opt.value === normAction);
    btn.textContent = opt.label;
    btn.dataset.action = opt.value;
    actionSeg.appendChild(btn);
    actionBtns.push({ btn, value: opt.value });
  }

  actionBlock.append(actionLabel, actionSeg);

  const doneBtn = document.createElement('button');
  doneBtn.type = 'button';
  doneBtn.className = 'sheet-btn btn-primary timer-done-btn';
  doneBtn.textContent = 'Done';

  drawer.append(grabber, titleEl, presetsRow, customRow, hintEl, actionBlock, doneBtn);

  let cancelTimerBtn = null;
  if (active) {
    cancelTimerBtn = document.createElement('button');
    cancelTimerBtn.type = 'button';
    cancelTimerBtn.className = 'sheet-btn sheet-btn-danger timer-cancel-btn';
    cancelTimerBtn.textContent = 'Cancel Timer';
    drawer.appendChild(cancelTimerBtn);
  }

  host.appendChild(drawer);

  const state = {
    active: Boolean(active),
    action: normAction,
    validDurationSec: initH * 3600 + initM * 60,
    settled: false,
    onConfirm,
    onCancelTimer,
    onDismiss,
  };
  timerState = state;
  activeOverlay = 'timer';

  function validateInputs() {
    const rawH = hoursInput.value.trim();
    const rawM = minsInput.value.trim();

    let valid = false;
    let totalSec = 0;

    if ((rawH !== '' || rawM !== '') && /^\d*$/.test(rawH) && /^\d*$/.test(rawM)) {
      const h = rawH === '' ? 0 : Number.parseInt(rawH, 10);
      const m = rawM === '' ? 0 : Number.parseInt(rawM, 10);
      if (Number.isInteger(h) && Number.isInteger(m) && h >= 0 && h <= 24 && m >= 0 && m <= 59) {
        totalSec = h * 3600 + m * 60;
        if (totalSec >= 60 && totalSec <= 86400) {
          valid = true;
        }
      }
    }

    state.validDurationSec = valid ? totalSec : 0;
    doneBtn.disabled = !valid;
    hintEl.classList.toggle('is-visible', !valid);
    hoursInput.classList.toggle('is-invalid', !valid);
    minsInput.classList.toggle('is-invalid', !valid);

    for (const { btn, preset } of presetBtns) {
      const match = valid && totalSec === preset.sec;
      btn.classList.toggle('is-selected', match);
      btn.setAttribute('aria-pressed', match ? 'true' : 'false');
    }

    return valid;
  }

  for (const { btn, preset } of presetBtns) {
    btn.addEventListener('click', () => {
      if (state.settled) return;
      hoursInput.value = String(preset.hours);
      minsInput.value = String(preset.mins);
      validateInputs();
    });
  }

  hoursInput.addEventListener('input', validateInputs);
  minsInput.addEventListener('input', validateInputs);

  function handleInputKeydown(e) {
    if (e.key === 'Enter' && validateInputs()) {
      e.preventDefault();
      submitConfirm();
    }
  }
  hoursInput.addEventListener('keydown', handleInputKeydown);
  minsInput.addEventListener('keydown', handleInputKeydown);

  for (const { btn, value } of actionBtns) {
    btn.addEventListener('click', () => {
      if (state.settled) return;
      state.action = value;
      for (const item of actionBtns) {
        const selected = item.value === value;
        item.btn.classList.toggle('is-selected', selected);
        item.btn.setAttribute('aria-checked', selected ? 'true' : 'false');
      }
    });
  }

  function submitConfirm() {
    if (state.settled) return;
    if (!validateInputs()) return;
    state.settled = true;
    doneBtn.disabled = true;
    if (cancelTimerBtn) cancelTimerBtn.disabled = true;

    const payload = {
      durationSec: state.validDurationSec,
      action: state.action,
    };
    const confirmCb = state.onConfirm;

    closeTimerSheet(false);

    if (typeof confirmCb === 'function') {
      confirmCb(payload);
    }
  }

  doneBtn.addEventListener('click', submitConfirm);

  if (cancelTimerBtn) {
    cancelTimerBtn.addEventListener('click', () => {
      if (state.settled) return;
      state.settled = true;
      doneBtn.disabled = true;
      cancelTimerBtn.disabled = true;

      const cancelCb = state.onCancelTimer;
      closeTimerSheet(false);

      if (typeof cancelCb === 'function') {
        cancelCb();
      }
    });
  }

  host.onclick = (e) => {
    if (e.target === host) {
      closeTimerSheet(true);
    }
  };

  onKeyHandler = (e) => {
    if (e.key === 'Escape' && timerState === state) {
      e.preventDefault();
      closeTimerSheet(true);
    }
  };
  window.addEventListener('keydown', onKeyHandler);

  validateInputs();

  requestAnimationFrame(() => {
    if (timerState !== state) return;
    host.classList.add('is-open');
    doneBtn.focus();
  });
}

export function hideSheet() {
  if (activeOverlay === 'disconnect' || disconnectState) {
    closeDisconnectSheet(true);
    return;
  }

  if (activeOverlay === 'timer' || timerState) {
    closeTimerSheet(true);
    return;
  }

  const host = ensureHost();
  activeOverlay = 'none';
  if (!host || !host.classList.contains('is-open')) return;
  host.onclick = null;
  host.classList.remove('is-open');
  host.setAttribute('aria-hidden', 'true');
  detachKeyHandler();

  clearPendingCleanup();
  closeCleanupTimer = window.setTimeout(() => {
    closeCleanupTimer = null;
    if (activeOverlay === 'none' && !disconnectState && !timerState && !host.classList.contains('is-open')) {
      host.classList.remove('is-drawer');
      host.innerHTML = '';
      restorePreviousFocus();
    }
  }, 210);
}

export function showBottomSheet({ title = '', body = null, actions = [] } = {}) {
  const host = ensureHost();
  if (!host) return;

  if (activeOverlay === 'disconnect' || disconnectState) {
    closeDisconnectSheet(false);
  }
  if (activeOverlay === 'timer' || timerState) {
    closeTimerSheet(false);
  }

  clearPendingCleanup();
  detachKeyHandler();
  previouslyFocused = document.activeElement;
  host.classList.remove('is-drawer');
  host.innerHTML = '';

  const dialog = document.createElement('div');
  dialog.className = 'sheet-dialog';
  dialog.setAttribute('role', 'dialog');
  dialog.setAttribute('aria-modal', 'true');
  dialog.setAttribute('aria-label', title || 'Dialog');

  const head = document.createElement('div');
  head.className = 'sheet-head';

  const titleEl = document.createElement('div');
  titleEl.className = 'sheet-title';
  titleEl.textContent = title;

  const closeBtn = document.createElement('button');
  closeBtn.type = 'button';
  closeBtn.className = 'btn btn-icon';
  closeBtn.setAttribute('aria-label', 'Close dialog');
  closeBtn.innerHTML = '<svg width="10" height="10" viewBox="0 0 10 10" fill="none" aria-hidden="true"><path d="M1.5 1.5L8.5 8.5M8.5 1.5L1.5 8.5" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>';
  closeBtn.addEventListener('click', hideSheet);

  head.append(titleEl, closeBtn);
  dialog.appendChild(head);

  const bodyEl = document.createElement('div');
  bodyEl.className = 'sheet-body';
  if (typeof body === 'string') {
    const p = document.createElement('p');
    p.style.margin = '0';
    p.textContent = body;
    bodyEl.appendChild(p);
  } else if (body instanceof Node) {
    bodyEl.appendChild(body);
  }
  dialog.appendChild(bodyEl);

  if (actions.length > 0) {
    const foot = document.createElement('div');
    foot.className = 'sheet-foot';
    for (const act of actions) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn' + (act.primary ? ' btn-primary' : '') + (act.danger ? ' btn-danger' : '');
      btn.textContent = act.label;
      btn.addEventListener('click', () => {
        if (typeof act.onClick === 'function') {
          act.onClick();
        }
        if (act.close !== false) {
          hideSheet();
        }
      });
      foot.appendChild(btn);
    }
    dialog.appendChild(foot);
  }

  activeOverlay = 'help';
  host.appendChild(dialog);
  host.onclick = (e) => {
    if (e.target === host) {
      hideSheet();
    }
  };

  onKeyHandler = (e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      hideSheet();
    }
  };
  window.addEventListener('keydown', onKeyHandler);

  host.setAttribute('aria-hidden', 'false');
  requestAnimationFrame(() => {
    if (activeOverlay !== 'help') return;
    host.classList.add('is-open');
    closeBtn.focus();
  });
}

export function showHelpSheet() {
  const frag = document.createDocumentFragment();

  const items = [
    ['Select & Copy', 'Drag across log lines, then press Ctrl+C or right-click to copy.'],
    ['Recent (.jsonl)', 'Exports structured diagnostic lines from the active ring buffer.'],
    ['Full Archive (.zip)', 'Bundles rotated logs and session diagnostics for sharing.'],
    ['Scroll lock', 'Scrolling up or selecting text pauses auto-follow until you click Latest.'],
    ['Shortcuts', 'Ctrl+1 Home, Ctrl+2 Terminal, Ctrl+3 Settings, Ctrl+4 Help, Esc closes sheets.'],
  ];

  for (const [k, v] of items) {
    const row = document.createElement('div');
    row.className = 'sheet-kv';
    const key = document.createElement('strong');
    key.style.color = 'var(--text-primary)';
    key.style.fontWeight = '600';
    key.style.flex = '0 0 auto';
    key.textContent = k;
    const val = document.createElement('span');
    val.style.textAlign = 'right';
    val.textContent = v;
    row.append(key, val);
    frag.appendChild(row);
  }

  showBottomSheet({
    title: 'Terminal & Log Diagnostics',
    body: frag,
    actions: [{ label: 'Done', primary: true }],
  });
}
