const listeners = new Map();

function emit(type, msg) {
  const set = listeners.get(type);
  if (!set) return;
  for (const fn of set) {
    try {
      fn(msg);
    } catch (err) {
      console.error('[bridge] listener error for', type, err);
    }
  }
}

function handleIncoming(raw) {
  let msg = raw;
  if (typeof raw === 'string') {
    try {
      msg = JSON.parse(raw);
    } catch {
      return;
    }
  }
  if (!msg || typeof msg.type !== 'string') return;
  emit(msg.type, msg);
}

if (window.chrome && window.chrome.webview && typeof window.chrome.webview.addEventListener === 'function') {
  window.chrome.webview.addEventListener('message', (event) => {
    handleIncoming(event.data);
  });
}

// Allow host ExecuteScript dispatch fallback if ever used
window.__netshaperDispatch = handleIncoming;

export const bridge = {
  post(type, payload = {}) {
    const wire = JSON.stringify({ type, payload });
    if (window.chrome && window.chrome.webview && typeof window.chrome.webview.postMessage === 'function') {
      window.chrome.webview.postMessage(wire);
      return true;
    }
    return false;
  },

  on(type, fn) {
    if (!listeners.has(type)) {
      listeners.set(type, new Set());
    }
    listeners.get(type).add(fn);
    return () => {
      const set = listeners.get(type);
      if (set) set.delete(fn);
    };
  },
};
