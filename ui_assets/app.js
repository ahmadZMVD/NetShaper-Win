import { bridge } from '/bridge.js';
import { createHomeTab } from '/tabs/home.js';
import { createTerminalTab } from '/tabs/terminal.js';
import { createAccountTab } from '/tabs/account.js';
import { createHelpTab } from '/tabs/help.js';
import {
  hideSheet,
  isSheetOpen,
  openDisconnectSheet,
  closeDisconnectSheet,
  isDisconnectSheetOpen,
  openTimerSheet,
  closeTimerSheet,
  isTimerSheetOpen,
} from '/components/sheet.js';

const TABS = [
  { id: 'home', label: 'Home', panelId: 'panel-home', shortcut: '1', init: createHomeTab },
  { id: 'terminal', label: 'Terminal', panelId: 'panel-terminal', shortcut: '2', init: createTerminalTab },
  { id: 'account', label: 'Settings', panelId: 'panel-account', shortcut: '3', init: createAccountTab },
  { id: 'help', label: 'Help', panelId: 'panel-help', shortcut: '4', init: createHelpTab },
];

const headerEl = document.getElementById('app-header');
const headerStatusEl = document.getElementById('header-status');
const themeBtn = document.getElementById('btn-theme');
const minBtn = document.getElementById('btn-minimize');
const closeBtn = document.getElementById('btn-close');
const tabBarEl = document.getElementById('tab-bar');
const toastEl = document.getElementById('toast-pill');

let lastSnap = null;

function openTimerPopover() {
  openTimerSheet({
    active: !!lastSnap?.timerActive,
    remainingSec: lastSnap?.timerRemainingSec || 0,
    action: lastSnap?.timerAction || 'stop',
    onConfirm: ({ durationSec, action }) => {
      bridge.post('set_timer', { durationSec, action });
    },
    onCancelTimer: () => {
      bridge.post('cancel_timer', {});
    },
    onDismiss: () => {},
  });
}

const homeTab = createHomeTab(document.getElementById('panel-home'), {
  onOpenTimer: () => openTimerPopover(),
  onSettings: () => switchTab('account'),
});
const terminalTab = createTerminalTab(document.getElementById('panel-terminal'));
const accountTab = createAccountTab(document.getElementById('panel-account'));
const helpTab = createHelpTab(document.getElementById('panel-help'), {
  onNavigateTab: (id) => switchTab(id),
  onToast: (msg, kind = 'info') => showToast(msg, kind),
});

const tabButtons = [];
const tabPanels = [];

let activeTabIdx = 0;
let transitionToken = 0;
let transitionTimer = null;
let toastTimer = null;

function buildTabs() {
  tabBarEl.style.setProperty('--tab-count', String(TABS.length));
  tabBarEl.style.setProperty('--tab-index', '0');

  TABS.forEach((tab, idx) => {
    const btn = document.createElement('button');
    btn.id = `tab-${tab.id}`;
    btn.className = 'tab-btn';
    btn.type = 'button';
    btn.setAttribute('role', 'tab');
    btn.setAttribute('aria-label', tab.label);
    btn.setAttribute('aria-controls', tab.panelId);
    btn.setAttribute('aria-selected', idx === 0 ? 'true' : 'false');
    btn.tabIndex = idx === 0 ? 0 : -1;
    btn.textContent = tab.label;
    btn.addEventListener('click', () => switchTab(idx));
    tabBarEl.appendChild(btn);

    tabButtons.push(btn);
    tabPanels.push(document.getElementById(tab.panelId));
  });
}

function clearPanelMotion(panel) {
  panel.classList.remove('is-leaving', 'from-left', 'from-right', 'to-left', 'to-right');
}

function switchTab(nextIdxOrId) {
  const nextIdx = typeof nextIdxOrId === 'string'
    ? TABS.findIndex((t) => t.id === nextIdxOrId)
    : nextIdxOrId;
  if (nextIdx < 0 || nextIdx >= TABS.length || nextIdx === activeTabIdx) return;

  const prevIdx = activeTabIdx;
  const dir = nextIdx > prevIdx ? 1 : -1;
  activeTabIdx = nextIdx;

  const token = ++transitionToken;
  if (transitionTimer !== null) {
    window.clearTimeout(transitionTimer);
    transitionTimer = null;
  }

  tabBarEl.style.setProperty('--tab-index', String(nextIdx));

  tabButtons.forEach((btn, idx) => {
    const selected = idx === nextIdx;
    btn.setAttribute('aria-selected', selected ? 'true' : 'false');
    btn.tabIndex = selected ? 0 : -1;
  });

  // Immediately reset any 3rd panel so rapid clicks never leave orphan states
  tabPanels.forEach((panel, idx) => {
    if (idx !== prevIdx && idx !== nextIdx) {
      clearPanelMotion(panel);
      panel.classList.remove('is-active');
      panel.setAttribute('aria-hidden', 'true');
    }
  });

  const prevPanel = tabPanels[prevIdx];
  const nextPanel = tabPanels[nextIdx];

  clearPanelMotion(prevPanel);
  prevPanel.classList.remove('is-active');
  prevPanel.classList.add('is-leaving', dir > 0 ? 'to-left' : 'to-right');
  prevPanel.setAttribute('aria-hidden', 'true');

  clearPanelMotion(nextPanel);
  nextPanel.classList.add(dir > 0 ? 'from-right' : 'from-left');
  nextPanel.setAttribute('aria-hidden', 'false');

  // Force layout before promoting to active so enter transition plays cleanly
  void nextPanel.offsetWidth;
  nextPanel.classList.remove('from-right', 'from-left');
  nextPanel.classList.add('is-active');

  if (TABS[nextIdx].id === 'terminal') {
    terminalTab.onActivated();
  }

  transitionTimer = window.setTimeout(() => {
    if (token !== transitionToken) return;
    clearPanelMotion(prevPanel);
    transitionTimer = null;
  }, 320);
}

function applyTheme(theme) {
  const norm = theme === 'light' ? 'light' : 'dark';
  document.documentElement.dataset.theme = norm;
  themeBtn.setAttribute('aria-checked', norm === 'light' ? 'true' : 'false');
}

function normalizeHeaderState(raw) {
  const s = String(raw || 'stopped').toLowerCase();
  if (s === 'connected' || s === 'running' || s === 'active') return 'connected';
  if (s === 'connecting' || s === 'starting' || s === 'reconnecting') return 'connecting';
  if (s === 'degraded') return 'degraded';
  if (s === 'reauthing' || s === 'reauth' || s === 'auth_required') return 'reauth';
  if (s === 'error' || s === 'failed') return 'error';
  return 'stopped';
}

function updateHeaderStatus(rawState) {
  const norm = normalizeHeaderState(rawState);
  headerStatusEl.dataset.state = norm;
  const label = norm.charAt(0).toUpperCase() + norm.slice(1);
  headerStatusEl.setAttribute('aria-label', `Connection status: ${label}`);
}

function showToast(text, kind = 'info') {
  if (!text) return;
  toastEl.textContent = text;
  toastEl.dataset.kind = kind;
  toastEl.classList.add('is-visible');
  if (toastTimer !== null) {
    window.clearTimeout(toastTimer);
  }
  toastTimer = window.setTimeout(() => {
    toastEl.classList.remove('is-visible');
    toastTimer = null;
  }, 2400);
}

// Header frameless drag handling
headerEl.addEventListener('pointerdown', (e) => {
  if (e.button !== 0) return;
  if (e.target.closest('[data-no-drag]')) return;
  if (e.detail >= 2) return;
  e.preventDefault();
  bridge.post('window_drag');
});

// Header buttons
themeBtn.addEventListener('click', () => {
  const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
  applyTheme(next);
  bridge.post('set_theme', { theme: next });
});

minBtn.addEventListener('click', () => {
  bridge.post('window_minimize');
});

closeBtn.addEventListener('click', () => {
  bridge.post('window_close');
});

// Global keyboard shortcuts (never block Ctrl+C/V/A)
window.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    if (isDisconnectSheetOpen()) {
      e.preventDefault();
      closeDisconnectSheet(true);
      return;
    }
    if (isTimerSheetOpen()) {
      e.preventDefault();
      closeTimerSheet(true);
      return;
    }
    if (isSheetOpen()) {
      e.preventDefault();
      hideSheet();
      return;
    }
  }

  if (e.ctrlKey && !e.altKey && !e.shiftKey && !e.metaKey) {
    if (e.key === '1') {
      e.preventDefault();
      switchTab(0);
    } else if (e.key === '2') {
      e.preventDefault();
      switchTab(1);
    } else if (e.key === '3') {
      e.preventDefault();
      switchTab(2);
    } else if (e.key === '4') {
      e.preventDefault();
      switchTab(3);
    }
  }
});

// Bridge subscriptions
bridge.on('snapshot', (msg) => {
  const snap = msg.data || msg;
  if (!snap) return;
  if (snap.reauthPhase === 'done' && lastSnap?.reauthPhase !== 'done' && snap.githubUser) {
    showToast('Signed in as @' + snap.githubUser, 'success');
  }
  if (snap.reauthPhase === 'canceled' && lastSnap?.reauthPhase !== 'canceled') showToast('Sign-in canceled');
  lastSnap = snap;
  if (snap.theme === 'light' || snap.theme === 'dark') {
    applyTheme(snap.theme);
  }
  const stateUpper = String(snap.state || '').toUpperCase();
  if ((stateUpper === 'STOPPED' || stateUpper === 'STOPPING') && isDisconnectSheetOpen()) {
    closeDisconnectSheet(false);
  }
  updateHeaderStatus(snap.state);
  homeTab.update(snap);
  terminalTab.updateSnapshot(snap);
  accountTab.update(snap);
  if (helpTab && typeof helpTab.update === 'function') {
    helpTab.update(snap);
  }
});

bridge.on('close_disconnect_sheet', () => {
  closeDisconnectSheet(false);
});

bridge.on('open_disconnect_sheet', (msg) => {
  const payload = (msg && msg.data && typeof msg.data === 'object') ? msg.data : (msg || {});
  switchTab('home');
  openDisconnectSheet({
    intent: payload.intent || 'disconnect',
    codespaceName: payload.codespaceName || '',
    onConfirm: (res) => {
      bridge.post('disconnect_confirm', res);
    },
    onCancel: () => {
      bridge.post('disconnect_cancel', {});
    },
  });
});

bridge.on('logs', (msg) => {
  terminalTab.appendLogs(msg);
});

bridge.on('lifecycle', (msg) => {
  if (typeof msg.paused === 'boolean') {
    document.body.classList.toggle('ns-paused', msg.paused);
  }
  if (typeof msg.focused === 'boolean') {
    document.body.classList.toggle('ns-unfocused', !msg.focused);
  }
  if (typeof msg.glass === 'boolean') {
    document.documentElement.dataset.glass = msg.glass ? '1' : '0';
  }
});

bridge.on('toast', (msg) => {
  showToast(msg.text, msg.kind || 'info');
});

// Sync initial theme switch ARIA state from boot.js
applyTheme(document.documentElement.dataset.theme);
buildTabs();

requestAnimationFrame(() => {
  bridge.post('ui_ready');
});
