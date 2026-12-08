import { bridge } from '/bridge.js';

const MAX_LINES = 2500;
const DEFERRED_TRIM_CAP = 2650;
const STICK_THRESHOLD_PX = 28;

function levelClass(level) {
  const l = String(level || '').toLowerCase();
  if (l === 'warn' || l === 'warning') return 'lvl-warn';
  if (l === 'error' || l === 'err' || l === 'fatal') return 'lvl-error';
  if (l === 'ok' || l === 'success') return 'lvl-ok';
  if (l === 'debug' || l === 'trace') return 'lvl-debug';
  return '';
}

function isEditableTarget(target) {
  if (!target || !(target instanceof Element)) return false;
  const tag = target.tagName;
  if (tag === 'INPUT' || tag === 'TEXTAREA') return true;
  return Boolean(target.isContentEditable);
}

export function createTerminalTab(container) {
  container.classList.add('tab-panel-terminal');
  container.innerHTML = `
    <div class="term-toolbar">
      <div class="term-meta">
        <span class="term-count tabular-nums num" id="term-line-count">0 / ${MAX_LINES}</span>
        <span class="term-export-status" id="term-export-status" hidden></span>
      </div>

      <div class="term-actions">
        <button id="btn-term-clear" class="btn btn-sm" type="button">Clear</button>

        <div class="export-wrap">
          <button id="btn-term-export" class="btn btn-sm" type="button" aria-haspopup="menu" aria-expanded="false">Export</button>
          <div id="term-export-menu" class="export-menu" role="menu">
            <button class="export-item" type="button" role="menuitem" data-export-mode="recent">
              <span>Recent Logs</span>
              <span class="export-ext">.jsonl</span>
            </button>
            <button class="export-item" type="button" role="menuitem" data-export-mode="archive">
              <span>Full Archive</span>
              <span class="export-ext">.zip</span>
            </button>
          </div>
        </div>
      </div>
    </div>

    <div class="term-pane-wrap">
      <div id="term-log-list" class="term-log-list" role="log" aria-live="off" aria-label="Live tunnel logs">
        <div class="term-empty" id="term-empty">Waiting for log output...</div>
      </div>
      <button id="btn-term-jump" class="term-jump-btn" type="button">\u2193 Latest</button>
    </div>
  `;

  const lineCountEl = container.querySelector('#term-line-count');
  const exportStatusEl = container.querySelector('#term-export-status');
  const clearBtn = container.querySelector('#btn-term-clear');
  const exportBtn = container.querySelector('#btn-term-export');
  const exportMenu = container.querySelector('#term-export-menu');
  const logList = container.querySelector('#term-log-list');
  const emptyEl = container.querySelector('#term-empty');
  const jumpBtn = container.querySelector('#btn-term-jump');

  // Custom Apple Glass context menu mounted on body to avoid overflow clipping
  const ctxMenu = document.createElement('div');
  ctxMenu.className = 'term-ctx-menu';
  ctxMenu.setAttribute('role', 'menu');
  ctxMenu.hidden = true;
  ctxMenu.innerHTML = `
    <button type="button" class="term-ctx-item" role="menuitem" data-ctx-action="copy">Copy</button>
    <button type="button" class="term-ctx-item" role="menuitem" data-ctx-action="select-all">Select All</button>
  `;
  document.body.appendChild(ctxMenu);

  const ctxCopyBtn = ctxMenu.querySelector('[data-ctx-action="copy"]');
  const ctxSelectAllBtn = ctxMenu.querySelector('[data-ctx-action="select-all"]');

  let isPinnedToBottom = true;
  let isPointerSelecting = false;
  let lineTotal = 0;

  function isTerminalActive() {
    return container.classList.contains('is-active');
  }

  function isNearBottom() {
    return logList.scrollHeight - logList.scrollTop - logList.clientHeight <= STICK_THRESHOLD_PX;
  }

  function getTermSelectionText() {
    const sel = window.getSelection();
    if (!sel || sel.isCollapsed || sel.rangeCount === 0) return '';
    const anchor = sel.anchorNode;
    const focus = sel.focusNode;
    const inside = (anchor && logList.contains(anchor)) || (focus && logList.contains(focus));
    if (!inside) return '';
    return sel.toString();
  }

  function hasTermSelection() {
    return getTermSelectionText().length > 0;
  }

  function shouldAutoScroll() {
    return isPinnedToBottom && !isPointerSelecting && !hasTermSelection();
  }

  function updateJumpVisibility() {
    const show = lineTotal > 0 && (!isPinnedToBottom || isPointerSelecting || hasTermSelection());
    jumpBtn.classList.toggle('is-visible', show);
  }

  function scrollToBottom() {
    const sel = window.getSelection();
    if (sel && !sel.isCollapsed && hasTermSelection()) {
      sel.removeAllRanges();
    }
    isPointerSelecting = false;
    isPinnedToBottom = true;
    logList.scrollTop = logList.scrollHeight;
    jumpBtn.classList.remove('is-visible');
  }

  function closeExportMenu() {
    exportMenu.classList.remove('is-open');
    exportBtn.setAttribute('aria-expanded', 'false');
  }

  function closeCtxMenu() {
    if (ctxMenu.hidden) return;
    ctxMenu.classList.remove('is-open');
    ctxMenu.hidden = true;
  }

  function selectAllLogs() {
    if (emptyEl.parentNode === logList || logList.childElementCount === 0) return;
    const range = document.createRange();
    range.selectNodeContents(logList);
    const sel = window.getSelection();
    if (!sel) return;
    sel.removeAllRanges();
    sel.addRange(range);
    updateJumpVisibility();
  }

  function trimOverflow(cap, preserveScroll) {
    let removedHeight = 0;
    while (logList.childElementCount > cap) {
      const first = logList.firstElementChild;
      if (!first || first === emptyEl) break;
      if (preserveScroll) {
        removedHeight += first.offsetHeight || 0;
      }
      first.remove();
    }
    if (preserveScroll && removedHeight > 0) {
      logList.scrollTop = Math.max(0, logList.scrollTop - removedHeight);
    }
  }

  function createLine(entry) {
    const row = document.createElement('div');
    const lvl = levelClass(entry.level);
    row.className = lvl ? `term-line ${lvl}` : 'term-line';

    const ts = entry.ts ? String(entry.ts) : '';
    const msg = entry.text != null ? String(entry.text) : '';

    if (ts) {
      const tsEl = document.createElement('span');
      tsEl.className = 'term-ts';
      tsEl.textContent = ts;
      row.appendChild(tsEl);
      row.appendChild(document.createTextNode(' '));
    }

    const msgEl = document.createElement('span');
    msgEl.className = 'term-msg';
    msgEl.textContent = msg;
    row.appendChild(msgEl);

    return row;
  }

  logList.addEventListener('scroll', () => {
    closeCtxMenu();
    isPinnedToBottom = isNearBottom();
    updateJumpVisibility();
  }, { passive: true });

  logList.addEventListener('pointerdown', (e) => {
    if (e.button === 0) {
      isPointerSelecting = true;
      updateJumpVisibility();
    }
  });

  function handlePointerEnd() {
    if (!isPointerSelecting) return;
    isPointerSelecting = false;
    trimOverflow(MAX_LINES, !shouldAutoScroll());
    updateJumpVisibility();
  }

  window.addEventListener('pointerup', handlePointerEnd);
  window.addEventListener('pointercancel', handlePointerEnd);

  document.addEventListener('selectionchange', () => {
    if (!isTerminalActive()) return;
    updateJumpVisibility();
  });

  jumpBtn.addEventListener('click', scrollToBottom);

  clearBtn.addEventListener('click', () => {
    closeCtxMenu();
    closeExportMenu();
    bridge.post('clear_logs');
  });

  exportBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    closeCtxMenu();
    const nextOpen = !exportMenu.classList.contains('is-open');
    exportMenu.classList.toggle('is-open', nextOpen);
    exportBtn.setAttribute('aria-expanded', nextOpen ? 'true' : 'false');
  });

  exportMenu.addEventListener('click', (e) => {
    const item = e.target.closest('[data-export-mode]');
    if (!item) return;
    const mode = item.getAttribute('data-export-mode');
    closeExportMenu();
    bridge.post('export_logs', { mode });
  });

  // Custom Apple Glass context menu on right-click
  logList.addEventListener('contextmenu', (e) => {
    e.preventDefault();
    closeExportMenu();

    const selText = getTermSelectionText();
    const hasLogs = emptyEl.parentNode !== logList && logList.childElementCount > 0;
    ctxCopyBtn.disabled = selText.length === 0;
    ctxSelectAllBtn.disabled = !hasLogs;

    ctxMenu.hidden = false;
    ctxMenu.classList.add('is-open');

    const pad = 8;
    const rect = ctxMenu.getBoundingClientRect();
    const maxLeft = Math.max(pad, window.innerWidth - rect.width - pad);
    const maxTop = Math.max(pad, window.innerHeight - rect.height - pad);
    const left = Math.min(Math.max(pad, e.clientX), maxLeft);
    const top = Math.min(Math.max(pad, e.clientY), maxTop);

    ctxMenu.style.left = `${left}px`;
    ctxMenu.style.top = `${top}px`;
  });

  // Preserve current text selection when clicking context menu items
  ctxMenu.addEventListener('mousedown', (e) => {
    e.preventDefault();
  });

  ctxMenu.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-ctx-action]');
    if (!btn || btn.disabled) return;
    const action = btn.getAttribute('data-ctx-action');
    if (action === 'copy') {
      const selText = getTermSelectionText();
      closeCtxMenu();
      if (selText.length > 0) {
        bridge.post('copy_text', { text: selText });
      }
    } else if (action === 'select-all') {
      closeCtxMenu();
      selectAllLogs();
    }
  });

  document.addEventListener('pointerdown', (e) => {
    if (!ctxMenu.hidden && !ctxMenu.contains(e.target)) {
      closeCtxMenu();
    }
  });

  document.addEventListener('click', (e) => {
    if (!exportMenu.contains(e.target) && e.target !== exportBtn) {
      closeExportMenu();
    }
    if (!ctxMenu.hidden && !ctxMenu.contains(e.target)) {
      closeCtxMenu();
    }
  });

  window.addEventListener('blur', () => {
    closeCtxMenu();
    closeExportMenu();
  });

  // Dismiss menus on tab switch
  const tabObserver = new MutationObserver(() => {
    if (!isTerminalActive()) {
      closeCtxMenu();
      closeExportMenu();
    }
  });
  tabObserver.observe(container, { attributes: true, attributeFilter: ['class'] });

  // WebView2-proof Ctrl+C / Ctrl+A & Escape handling
  window.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      if (!ctxMenu.hidden) {
        e.preventDefault();
        closeCtxMenu();
      }
      if (exportMenu.classList.contains('is-open')) {
        closeExportMenu();
      }
      return;
    }

    if (!isTerminalActive()) return;
    if (isEditableTarget(e.target)) return;

    if ((e.ctrlKey || e.metaKey) && !e.altKey) {
      const key = e.key.toLowerCase();
      if (key === 'c') {
        const selText = getTermSelectionText();
        if (selText.length > 0) {
          e.preventDefault();
          bridge.post('copy_text', { text: selText });
        }
      } else if (key === 'a') {
        e.preventDefault();
        selectAllLogs();
      }
    }
  });

  return {
    updateSnapshot(snap) {
      if (!snap) return;
      if (snap.exportStatus) {
        exportStatusEl.textContent = snap.exportStatus;
        exportStatusEl.hidden = false;
      } else {
        exportStatusEl.textContent = '';
        exportStatusEl.hidden = true;
      }
    },

    appendLogs(msg) {
      if (!msg) return;
      const lines = Array.isArray(msg.lines) ? msg.lines : [];
      const autoFollow = shouldAutoScroll();

      if (msg.reset) {
        logList.replaceChildren();
        lineTotal = 0;
        if (lines.length === 0) {
          logList.appendChild(emptyEl);
          lineCountEl.textContent = `0 / ${MAX_LINES}`;
          jumpBtn.classList.remove('is-visible');
          return;
        }
      }

      if (lines.length > 0) {
        if (emptyEl.parentNode === logList) {
          emptyEl.remove();
        }
        const frag = document.createDocumentFragment();
        for (const entry of lines) {
          frag.appendChild(createLine(entry));
        }
        logList.appendChild(frag);

        const cap = isPointerSelecting ? DEFERRED_TRIM_CAP : MAX_LINES;
        trimOverflow(cap, !autoFollow);
      }

      const domCount = emptyEl.parentNode === logList ? 0 : logList.childElementCount;
      lineTotal = typeof msg.total === 'number' ? msg.total : domCount;
      lineCountEl.textContent = `${lineTotal} / ${MAX_LINES}`;

      if (autoFollow) {
        logList.scrollTop = logList.scrollHeight;
        isPinnedToBottom = true;
        jumpBtn.classList.remove('is-visible');
      } else {
        updateJumpVisibility();
      }
    },

    onActivated() {
      if (shouldAutoScroll()) {
        requestAnimationFrame(() => {
          if (shouldAutoScroll()) {
            logList.scrollTop = logList.scrollHeight;
          }
        });
      }
    },
  };
}
