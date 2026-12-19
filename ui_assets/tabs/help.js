import { bridge } from '/bridge.js';

const HTTPS_SCHEME = 'https' + '://';

const STEP_SLUGS = {
  signup: 'github.com/signup',
  newRepo: 'github.com/new',
  newCodespace: 'github.com/codespaces/new',
};

function renderUrlPill(slug, ariaLabel) {
  return `
    <button class="help-url-pill mono" type="button" data-slug="${slug}" aria-label="${ariaLabel}">
      <span class="help-url-pill-text">${slug}</span>
      <span class="help-url-pill-icon" aria-hidden="true">
        <svg class="help-icon-copy" width="12" height="12" viewBox="0 0 16 16" fill="none">
          <rect x="5" y="5" width="8.5" height="8.5" rx="2" stroke="currentColor" stroke-width="1.4"/>
          <path d="M11 5V3.5A1.5 1.5 0 0 0 9.5 2h-6A1.5 1.5 0 0 0 2 3.5v6A1.5 1.5 0 0 0 3.5 11H5" stroke="currentColor" stroke-width="1.4"/>
        </svg>
        <svg class="help-icon-check" width="12" height="12" viewBox="0 0 16 16" fill="none" hidden>
          <path d="M3.2 8.4L6.4 11.6L12.8 4.8" stroke="var(--status-green)" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
      </span>
    </button>
  `;
}

export function createHelpTab(container, opts = {}) {
  container.innerHTML = `
    <div class="help-steps" aria-label="Setup guide">
      <section class="glass-card help-step-card">
        <div class="help-step-head">
          <span class="help-step-num" aria-hidden="true">1</span>
          <h2 class="help-step-title">Create a GitHub Account</h2>
        </div>
        <p class="help-step-body">Sign up for a free GitHub account to get monthly Codespaces hours.</p>
        ${renderUrlPill(STEP_SLUGS.signup, 'Copy GitHub signup URL')}
      </section>

      <section class="glass-card help-step-card">
        <div class="help-step-head">
          <span class="help-step-num" aria-hidden="true">2</span>
          <h2 class="help-step-title">Create a Repository</h2>
        </div>
        <p class="help-step-body">Enter any name, check <strong>Add a README file</strong>, and click <strong>Create repository</strong>.</p>
        ${renderUrlPill(STEP_SLUGS.newRepo, 'Copy GitHub new repository URL')}
      </section>

      <section class="glass-card help-step-card">
        <div class="help-step-head">
          <span class="help-step-num" aria-hidden="true">3</span>
          <h2 class="help-step-title">Launch a 2-Core Codespace</h2>
        </div>
        <p class="help-step-body">Pick your repo, select <strong>2-core</strong> (maximizes free monthly hours), choose <strong>US East / US West (Recommended)</strong> (any region works), and click <strong>Create codespace</strong>.</p>
        ${renderUrlPill(STEP_SLUGS.newCodespace, 'Copy GitHub new codespace URL')}
      </section>

      <section class="glass-card help-step-card">
        <div class="help-step-head">
          <span class="help-step-num" aria-hidden="true">4</span>
          <h2 class="help-step-title">Copy the Codespace Name from URL</h2>
        </div>
        <p class="help-step-body">Once loaded, copy the highlighted name from your browser address bar:</p>
        <div class="help-url-bar mono" id="help-url-bar" aria-label="Example Codespace browser address"></div>
        <div class="help-url-pointer">\u2191 Copy this Codespace name</div>
      </section>

      <section class="glass-card help-step-card">
        <div class="help-step-head">
          <span class="help-step-num" aria-hidden="true">5</span>
          <h2 class="help-step-title">Sign In &amp; Connect in NetShaper</h2>
        </div>
        <p class="help-step-body">Paste the Codespace name in Settings, sign in once, then connect from Home.</p>
        <button id="help-open-account" class="btn btn-primary help-cta-btn" type="button">Open Settings Tab →</button>
      </section>

      <section class="glass-card help-step-card">
        <div class="help-step-head">
          <span class="help-step-num" aria-hidden="true">6</span>
          <h2 class="help-step-title">System Proxy &amp; TUN Mode</h2>
        </div>
        <p class="help-step-body">Select the globe under Timer on Home or turn on Auto System Proxy in Settings. No administrator rights are needed. Chrome, Edge, Firefox, VS Code and Telegram can use it when set to follow Windows proxy settings. Local traffic stays direct. Iran bypass is on by default.</p>
        <h3 class="help-step-title">Need System-Wide TUN Mode?</h3>
        <p class="help-step-body">For games, command-line tools and apps that ignore the system proxy, use an external TUN client. Native TUN is planned for a future release.</p>
        <ol class="help-step-body tun-guide">
          <li>Keep the tunnel connected and turn off System Proxy in NetShaper.</li>
          <li>In v2rayN, sing-box or Hiddify, add the SOCKS5 endpoint below as the outbound.</li>
          <li>Route NetShaper.exe, gh.exe and ssh.exe directly to avoid loops. Then enable TUN. This SSH tunnel carries TCP only.</li>
        </ol>
        <button type="button" id="help-copy-socks" class="help-url-pill mono" title="Copy SOCKS5 address">127.0.0.1:1080</button>
      </section>
    </div>
  `;

  // Assemble visual address-bar diagram with DOM text nodes
  const urlBarEl = container.querySelector('#help-url-bar');
  const schemeNode = document.createElement('span');
  schemeNode.className = 'help-url-scheme';
  schemeNode.textContent = HTTPS_SCHEME;

  const slugNode = document.createElement('span');
  slugNode.className = 'help-url-slug';
  slugNode.textContent = 'example-project-1234';

  const domainNode = document.createElement('span');
  domainNode.className = 'help-url-domain';
  domainNode.textContent = '.github.dev';

  urlBarEl.append(schemeNode, slugNode, domainNode);

  const pillTimers = new WeakMap();

  container.addEventListener('click', (e) => {
    const pill = e.target.closest('.help-url-pill[data-slug]');
    if (!pill) return;

    const slug = pill.getAttribute('data-slug');
    if (!slug) return;

    bridge.post('copy_text', { text: HTTPS_SCHEME + slug });
    opts.onToast?.('Copied URL');

    const copyIcon = pill.querySelector('.help-icon-copy');
    const checkIcon = pill.querySelector('.help-icon-check');
    pill.classList.add('is-copied');
    if (copyIcon) copyIcon.hidden = true;
    if (checkIcon) checkIcon.hidden = false;

    const prevTimer = pillTimers.get(pill);
    if (prevTimer != null) {
      window.clearTimeout(prevTimer);
    }
    const nextTimer = window.setTimeout(() => {
      pill.classList.remove('is-copied');
      if (copyIcon) copyIcon.hidden = false;
      if (checkIcon) checkIcon.hidden = true;
      pillTimers.delete(pill);
    }, 1200);
    pillTimers.set(pill, nextTimer);
  });

  const openAcctBtn = container.querySelector('#help-open-account');
  openAcctBtn.addEventListener('click', () => {
    opts.onNavigateTab?.('account');
  });

  const socks = container.querySelector('#help-copy-socks');
  socks.addEventListener('click', () => bridge.post('copy_text', { text: socks.textContent }));
  return {
    update(snap) { socks.textContent = snap.proxyHealth?.socksAddr || '127.0.0.1:1080'; },
  };
}
