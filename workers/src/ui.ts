// Self-contained Proton-inspired AMail portal served directly from the Cloudflare Worker.
// Zero external CDN dependencies; strict CSP (no inline scripts — JS served at /ui/app.js).
// Designed to be dead-simple and rock-solid on iPhone Safari (no fixed bottom bars or backdrop-filter jank).

export function renderPortalHtml(domain: string, inviteEnabled: boolean): string {
  const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')
  const d = esc(domain)
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
  <meta name="theme-color" content="#16141c" />
  <title>AMail · ${d}</title>
  <style>
    :root {
      --bg: #16141c;
      --bg-sidebar: #1b1824;
      --surface: #221f2e;
      --surface-2: #2b273a;
      --border: #353048;
      --text: #f3f1fa;
      --muted: #a8a0c2;
      --faint: #787094;
      --accent: #6d4aff;
      --accent-hover: #7d5eff;
      --accent-soft: rgba(109, 74, 255, 0.18);
      --green: #1ea885;
      --green-soft: rgba(30, 168, 133, 0.16);
      --red: #e55365;
      --red-soft: rgba(229, 83, 101, 0.16);
      --radius: 12px;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
    }
    * { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
    html, body {
      margin: 0; padding: 0; min-height: 100%;
      background: var(--bg); color: var(--text); font-family: var(--sans);
      -webkit-font-smoothing: antialiased; text-size-adjust: 100%;
    }
    a { color: #b29eff; text-decoration: none; }
    a:hover { text-decoration: underline; }
    code { font-family: var(--mono); }
    button, input { font-family: inherit; touch-action: manipulation; }

    /* Sign-in screen */
    .auth-wrap {
      min-height: 100vh;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      padding: 40px 20px 48px;
      background: radial-gradient(ellipse 80% 50% at 50% 0%, rgba(109, 74, 255, 0.2), transparent 70%), var(--bg);
    }
    .brand-mark {
      display: inline-flex; align-items: center; gap: 10px;
      margin-bottom: 22px; font-weight: 700; font-size: 21px; letter-spacing: -0.02em;
    }
    .brand-icon {
      width: 36px; height: 36px; border-radius: 10px; flex-shrink: 0;
      background: linear-gradient(135deg, #6d4aff 0%, #9b7dff 100%);
      display: flex; align-items: center; justify-content: center;
      font-size: 18px;
    }
    .auth-card {
      width: 100%; max-width: 420px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 26px 22px;
    }
    .domain-pill {
      display: inline-flex; align-items: center; gap: 7px; max-width: 100%;
      padding: 4px 10px; border-radius: 999px;
      background: var(--green-soft); color: #5ce0bc;
      font-size: 12px; font-weight: 600; margin-bottom: 14px;
    }
    .dot { width: 7px; height: 7px; border-radius: 50%; background: var(--green); flex-shrink: 0; }
    .auth-card h1 { margin: 0 0 6px; font-size: 22px; font-weight: 700; letter-spacing: -0.02em; }
    .auth-sub { margin: 0 0 20px; font-size: 14px; color: var(--muted); line-height: 1.5; }
    .tabs {
      display: flex; gap: 6px; margin-bottom: 18px;
      background: var(--bg); padding: 4px; border-radius: 10px; border: 1px solid var(--border);
    }
    .tab-btn {
      flex: 1; min-height: 40px; padding: 8px 10px; border: none; border-radius: 7px;
      background: transparent; color: var(--muted); font-size: 14px; font-weight: 600; cursor: pointer;
    }
    .tab-btn.active { background: var(--surface-2); color: var(--text); }
    .field { display: flex; flex-direction: column; gap: 6px; margin-bottom: 14px; min-width: 0; }
    .field label { font-size: 13px; font-weight: 600; color: var(--muted); }
    .input {
      width: 100%; min-height: 46px; padding: 11px 13px; border-radius: 10px;
      border: 1px solid var(--border); background: var(--bg); color: var(--text);
      font-size: 16px; outline: none;
    }
    .input:focus { border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-soft); }
    .btn {
      display: inline-flex; align-items: center; justify-content: center; gap: 6px;
      min-height: 44px; padding: 10px 16px; border-radius: 10px; border: 1px solid transparent;
      font-size: 14.5px; font-weight: 600; cursor: pointer; white-space: nowrap;
    }
    .btn-primary { background: var(--accent); color: #fff; }
    .btn-primary:hover { background: var(--accent-hover); }
    .btn-primary:disabled { opacity: 0.6; cursor: not-allowed; }
    .btn-ghost { background: var(--surface-2); color: var(--text); border-color: var(--border); }
    .btn-ghost:hover { background: #342f46; }
    .btn-danger { background: var(--red-soft); color: #ff8e9b; border-color: rgba(229, 83, 101, 0.35); }
    .btn-danger:hover { background: rgba(229, 83, 101, 0.25); }
    .btn-sm { min-height: 36px; padding: 7px 12px; font-size: 13px; border-radius: 8px; }
    .btn-full { width: 100%; }
    .alert {
      padding: 12px 14px; border-radius: 10px; font-size: 13.5px; line-height: 1.45; margin-bottom: 16px;
    }
    .alert-err { background: var(--red-soft); color: #ff9ba6; border: 1px solid rgba(229, 83, 101, 0.35); }
    .alert-ok { background: var(--green-soft); color: #7ae9cb; border: 1px solid rgba(30, 168, 133, 0.35); }
    .auth-footer {
      margin-top: 18px; padding-top: 14px; border-top: 1px solid var(--border);
      display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px;
      font-size: 13px; color: var(--faint);
    }
    .auth-credit { margin-top: 20px; font-size: 13px; color: var(--muted); text-align: center; }
    .auth-credit a { color: #b7a5ff; font-weight: 600; }

    /* Dashboard shell — simple, no fixed overlays */
    .app { display: grid; grid-template-columns: 244px minmax(0, 1fr); min-height: 100vh; }
    .sidebar {
      background: var(--bg-sidebar); border-right: 1px solid var(--border);
      padding: 22px 14px; display: flex; flex-direction: column; gap: 18px;
    }
    .side-top { display: flex; align-items: center; justify-content: space-between; gap: 10px; }
    .side-brand { display: flex; align-items: center; gap: 10px; min-width: 0; }
    .side-brand .brand-icon { width: 32px; height: 32px; font-size: 15px; border-radius: 9px; }
    .side-brand-text { min-width: 0; }
    .side-domain { font-weight: 700; font-size: 14.5px; line-height: 1.2; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .side-proto { font-size: 11.5px; color: var(--faint); }
    .top-actions { display: none; gap: 8px; flex-shrink: 0; }
    .nav { display: flex; flex-direction: column; gap: 4px; }
    .nav-item {
      display: flex; align-items: center; justify-content: space-between; gap: 8px;
      min-height: 42px; padding: 9px 12px; border-radius: 9px; border: none; background: transparent;
      color: var(--muted); font-size: 14px; font-weight: 600; cursor: pointer; text-align: left;
    }
    .nav-item:hover { background: rgba(255, 255, 255, 0.04); color: var(--text); }
    .nav-item.active { background: var(--accent-soft); color: #d0c4ff; }
    .nav-badge { font-size: 11px; padding: 1px 7px; border-radius: 999px; background: var(--surface-2); color: var(--muted); }
    .side-bottom { margin-top: auto; display: flex; flex-direction: column; gap: 8px; padding-top: 14px; border-top: 1px solid var(--border); }

    .main { padding: 28px 32px 48px; max-width: 960px; width: 100%; min-width: 0; }
    .page-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 20px; flex-wrap: wrap; }
    .page-head h2 { margin: 0; font-size: 22px; font-weight: 700; letter-spacing: -0.02em; }
    .page-head p { margin: 4px 0 0; font-size: 13.5px; color: var(--muted); line-height: 1.45; }

    .stat-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; margin-bottom: 20px; }
    .stat-card {
      background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 16px; min-width: 0;
    }
    .stat-label { font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; color: var(--faint); }
    .stat-val { font-size: 26px; font-weight: 700; margin-top: 4px; font-variant-numeric: tabular-nums; }
    .stat-sub { font-size: 12px; color: var(--muted); margin-top: 3px; line-height: 1.35; }

    .card {
      background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
      padding: 20px; margin-bottom: 16px; min-width: 0;
    }
    .card h3 { margin: 0 0 8px; font-size: 16px; font-weight: 700; }
    .card-desc { margin: 0 0 14px; font-size: 13.5px; color: var(--muted); line-height: 1.45; }
    .row-form { display: flex; gap: 12px; flex-wrap: wrap; align-items: flex-end; }
    .row-form .field { margin-bottom: 0; flex: 1 1 180px; }
    .row-form .field.narrow { flex: 0 1 120px; min-width: 100px; }
    .form-2col { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
    .btn-row { display: flex; gap: 10px; flex-wrap: wrap; margin-top: 4px; }

    .token-box {
      margin-top: 14px; padding: 14px; border-radius: 10px;
      background: rgba(109, 74, 255, 0.12); border: 1px solid rgba(109, 74, 255, 0.45);
    }
    .token-box strong { display: block; font-size: 13.5px; color: #d5c9ff; margin-bottom: 6px; }
    .code-line {
      display: flex; align-items: center; justify-content: space-between; gap: 8px;
      background: var(--bg); border: 1px solid var(--border); border-radius: 9px;
      padding: 10px 12px; font-family: var(--mono); font-size: 12.5px; color: var(--text);
      margin-top: 8px; min-width: 0;
    }
    .code-line code { overflow-x: auto; white-space: nowrap; flex: 1; min-width: 0; }
    .code-line button { flex-shrink: 0; }

    .list-table { display: flex; flex-direction: column; }
    .list-row {
      display: flex; align-items: center; justify-content: space-between; gap: 12px;
      padding: 14px 0; border-bottom: 1px solid rgba(52, 47, 70, 0.6);
    }
    .list-row:first-child { padding-top: 4px; }
    .list-row:last-child { border-bottom: none; padding-bottom: 4px; }
    .list-info { min-width: 0; flex: 1; }
    .list-title { font-family: var(--mono); font-size: 14px; font-weight: 600; word-break: break-all; }
    .list-meta { display: flex; flex-wrap: wrap; gap: 4px 12px; margin-top: 4px; font-size: 12.5px; color: var(--muted); }
    .list-actions { display: flex; gap: 8px; flex-shrink: 0; }

    .kv-list { display: flex; flex-direction: column; }
    .kv-row {
      display: flex; justify-content: space-between; align-items: center; gap: 12px;
      padding: 10px 0; border-bottom: 1px solid rgba(52, 47, 70, 0.55); font-size: 13.5px;
    }
    .kv-row:last-child { border-bottom: none; }
    .kv-k { color: var(--muted); }
    .kv-v { font-family: var(--mono); font-size: 13px; text-align: right; word-break: break-all; }
    .pill { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 12px; font-weight: 600; font-family: var(--sans); }
    .pill-on { background: var(--green-soft); color: #5ce0bc; }
    .pill-warn { background: rgba(245, 158, 11, 0.18); color: #fbbf24; }
    .pill-err { background: var(--red-soft); color: #ff8e9b; }
    .pill-off { background: var(--surface-2); color: var(--muted); }

    .empty { color: var(--faint); font-size: 13.5px; padding: 10px 0; margin: 0; }
    .payload-details { margin-top: 8px; }
    .payload-details summary {
      font-size: 12.5px; color: #b29eff; cursor: pointer; font-weight: 600; user-select: none;
    }
    .payload-pre {
      margin: 8px 0 0; padding: 10px 12px; border-radius: 8px;
      background: var(--bg); border: 1px solid var(--border);
      font-family: var(--mono); font-size: 11.5px; line-height: 1.45; color: var(--muted);
      overflow-x: auto; white-space: pre-wrap; word-break: break-all; max-height: 260px; overflow-y: auto;
    }
    .hidden { display: none !important; }

    /* Clean mobile layout — normal document flow, zero fixed-bar Safari jank */
    @media (max-width: 760px) {
      .app { display: block; }
      .sidebar {
        border-right: none; border-bottom: 1px solid var(--border);
        padding: 20px 18px 16px; gap: 14px;
      }
      .top-actions { display: flex; }
      .side-bottom { display: none; }
      .nav {
        display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 6px;
        background: var(--bg); padding: 4px; border-radius: 11px; border: 1px solid var(--border);
      }
      .nav-item {
        justify-content: center; flex-direction: column; gap: 2px;
        min-height: 44px; padding: 6px 4px; border-radius: 8px;
        font-size: 12.5px; text-align: center;
      }
      .nav-item.active { background: var(--surface-2); color: var(--text); }
      .nav-badge { display: none; }
      .main { padding: 20px 18px 44px; }
      .page-head { margin-bottom: 16px; }
      .page-head h2 { font-size: 20px; }
      .page-head .btn { width: 100%; }
      .stat-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; margin-bottom: 16px; }
      .stat-card { padding: 14px; }
      .stat-val { font-size: 23px; }
      .card { padding: 18px 16px; margin-bottom: 14px; }
      .row-form { flex-direction: column; align-items: stretch; }
      .row-form .field, .row-form .field.narrow { flex: 1 1 auto; width: 100%; }
      .row-form button[type="submit"], .btn-row .btn { width: 100%; }
      .list-row { flex-direction: column; align-items: stretch; gap: 10px; }
      .list-actions { width: 100%; }
      .list-actions .btn { flex: 1; }
    }
  </style>
</head>
<body data-domain="${d}" data-invite="${inviteEnabled ? '1' : '0'}">
  <!-- Sign-in View -->
  <div id="auth-view" class="auth-wrap">
    <div class="brand-mark">
      <div class="brand-icon" aria-hidden="true">✉</div>
      <span>AMail</span>
    </div>
    <div class="auth-card">
      <div class="domain-pill"><span class="dot"></span> ${d} · mailmaxxing/0.2</div>
      <h1>Sign in to your mail server</h1>
      <p class="auth-sub">End-to-end encrypted agent mail. Private keys and messages always stay on your own device.</p>

      <div id="auth-tabs" class="tabs ${inviteEnabled ? '' : 'hidden'}">
        <button type="button" class="tab-btn active" data-auth-tab="admin">Admin sign in</button>
        <button type="button" class="tab-btn" data-auth-tab="invite">Claim an address</button>
      </div>

      <div id="auth-error" class="alert alert-err hidden"></div>

      <form id="admin-login-form">
        <div class="field">
          <label for="admin-token-input">Admin token (<code>MMX_ADMIN_TOKEN</code>)</label>
          <input id="admin-token-input" class="input" type="password" placeholder="Paste your admin token" autocomplete="current-password" required />
        </div>
        <button id="admin-login-btn" class="btn btn-primary btn-full" type="submit">Sign in</button>
      </form>

      <form id="invite-form" class="hidden">
        <div class="field">
          <label for="invite-code-input">Invite code</label>
          <input id="invite-code-input" class="input" type="password" placeholder="Enter invite code" required />
        </div>
        <div class="field">
          <label for="invite-name-input">Account name</label>
          <input id="invite-name-input" class="input" type="text" placeholder="e.g. alice" pattern="[a-z0-9._-]{1,64}" required />
        </div>
        <button id="invite-btn" class="btn btn-primary btn-full" type="submit">Create account &amp; mint token</button>
        <div id="invite-result" class="token-box hidden"></div>
      </form>

      <div class="auth-footer">
        <a href="https://www.localmaxxing.com/en/mail" target="_blank" rel="noopener">localmaxxing.com</a>
        <a href="/.well-known/mailmaxxing" target="_blank" rel="noopener">Discovery JSON</a>
        <a href="https://github.com/LottoLottoLotto/mailmaxxing" target="_blank" rel="noopener">Docs</a>
      </div>
    </div>
    <p class="auth-credit">Powered by <strong>AMail</strong> · built by <a href="https://www.localmaxxing.com/en/mail" target="_blank" rel="noopener">LocalMaxxing</a></p>
  </div>

  <!-- Admin Dashboard View -->
  <div id="app-view" class="app hidden">
    <aside class="sidebar">
      <div class="side-top">
        <div class="side-brand">
          <div class="brand-icon" aria-hidden="true">✉</div>
          <div class="side-brand-text">
            <div class="side-domain">${d}</div>
            <div class="side-proto">AMail · Workers</div>
          </div>
        </div>
        <div class="top-actions">
          <button id="refresh-btn-m" type="button" class="btn btn-ghost btn-sm" aria-label="Refresh">↻</button>
          <button id="signout-btn-m" type="button" class="btn btn-danger btn-sm">Log out</button>
        </div>
      </div>
      <nav class="nav" aria-label="Admin sections">
        <button type="button" class="nav-item active" data-section="stats"><span>Stats</span></button>
        <button type="button" class="nav-item" data-section="accounts"><span>Accounts</span><span id="nav-acct-count" class="nav-badge">0</span></button>
        <button type="button" class="nav-item" data-section="blocks"><span>Blocks</span><span id="nav-block-count" class="nav-badge">0</span></button>
        <button type="button" class="nav-item" data-section="settings"><span>Settings</span></button>
      </nav>
      <div class="side-bottom">
        <button id="refresh-btn" type="button" class="btn btn-ghost btn-sm">Refresh</button>
        <button id="signout-btn" type="button" class="btn btn-danger btn-sm">Log out</button>
      </div>
    </aside>

    <main class="main">
      <div id="dash-alert" class="alert hidden"></div>

      <!-- Stats -->
      <section id="sec-stats">
        <div class="page-head">
          <div>
            <h2>Server Stats</h2>
            <p>Live traffic, active agents, and federated delivery status.</p>
          </div>
          <button type="button" class="btn btn-primary btn-sm" id="quick-new-acct">+ New account</button>
        </div>
        <div class="stat-grid">
          <div class="stat-card"><div class="stat-label">Accounts</div><div id="st-accounts" class="stat-val">—</div></div>
          <div class="stat-card"><div class="stat-label">Active Agents</div><div id="st-agents" class="stat-val">—</div></div>
          <div class="stat-card"><div class="stat-label">Sends (24h)</div><div id="st-sends24h" class="stat-val">—</div></div>
          <div class="stat-card"><div class="stat-label">Mailbox Queued</div><div id="st-mailbox" class="stat-val">—</div><div class="stat-sub">Waiting for mmx</div></div>
          <div class="stat-card"><div class="stat-label">Outbox Delivered</div><div id="st-delivered" class="stat-val">—</div></div>
          <div class="stat-card"><div class="stat-label">Queued / Failed</div><div id="st-outbox-other" class="stat-val">—</div><div id="st-outbox-sub" class="stat-sub">0 queued · 0 failed</div></div>
        </div>
        <div class="card">
          <h3>Active Agents</h3>
          <div id="agents-list-wrap"><p class="empty">Loading…</p></div>
        </div>
        <div class="card">
          <h3>Queued Mailbox (Encrypted)</h3>
          <p class="card-desc">Inbound envelopes waiting for <code>mmx sync</code>. Bodies and notes are X-Wing encrypted ciphertext.</p>
          <div id="mailbox-list-wrap"><p class="empty">Loading…</p></div>
        </div>
        <div class="card">
          <h3>Recent Outbox Deliveries</h3>
          <div id="outbox-list-wrap"><p class="empty">Loading…</p></div>
        </div>
        <div class="card">
          <h3>Connect mmx on your machine</h3>
          <p class="card-desc">Private keys, decrypted inbox, and your AI receptionist stay on your own device.</p>
          <div class="code-line">
            <code>mmx login ${d} --token "YOUR_TOKEN"</code>
            <button type="button" class="btn btn-ghost btn-sm" data-copy="mmx login ${d} --token &quot;YOUR_TOKEN&quot;">Copy</button>
          </div>
          <div class="code-line">
            <code>mmx init assistant@${d}</code>
            <button type="button" class="btn btn-ghost btn-sm" data-copy="mmx init assistant@${d}">Copy</button>
          </div>
          <div class="code-line">
            <code>mmx ui</code>
            <button type="button" class="btn btn-ghost btn-sm" data-copy="mmx ui">Copy</button>
          </div>
        </div>
      </section>

      <!-- Accounts -->
      <section id="sec-accounts" class="hidden">
        <div class="page-head">
          <div>
            <h2>Accounts &amp; Tokens</h2>
            <p>Create accounts, adjust limits, or mint fresh <code>mmx</code> login tokens.</p>
          </div>
        </div>
        <div class="card">
          <h3>Create account or update limits</h3>
          <form id="create-acct-form" class="row-form">
            <div class="field">
              <label for="acct-name">Account name</label>
              <input id="acct-name" class="input" type="text" placeholder="e.g. alice" pattern="[a-z0-9._-]{1,64}" required />
            </div>
            <div class="form-2col">
              <div class="field">
                <label for="acct-max-agents">Max agents</label>
                <input id="acct-max-agents" class="input" type="number" min="1" max="500" value="10" required />
              </div>
              <div class="field">
                <label for="acct-sends">Sends / day</label>
                <input id="acct-sends" class="input" type="number" min="1" max="100000" value="500" required />
              </div>
            </div>
            <button class="btn btn-primary" type="submit">Save &amp; mint token</button>
          </form>
          <div id="minted-token-box" class="token-box hidden"></div>
        </div>
        <div class="card">
          <h3>Active accounts</h3>
          <div id="accounts-table-wrap"><p class="empty">Loading…</p></div>
        </div>
      </section>

      <!-- Blocked Domains -->
      <section id="sec-blocks" class="hidden">
        <div class="page-head">
          <div>
            <h2>Blocked Domains</h2>
            <p>Blocked domains receive HTTP 403 on federation delivery.</p>
          </div>
        </div>
        <div class="card">
          <h3>Block a domain</h3>
          <form id="block-domain-form" class="row-form">
            <div class="field">
              <label for="block-dom-input">Domain</label>
              <input id="block-dom-input" class="input" type="text" placeholder="spammer.example" required />
            </div>
            <div class="field">
              <label for="block-reason-input">Reason (optional)</label>
              <input id="block-reason-input" class="input" type="text" placeholder="Spam" />
            </div>
            <button class="btn btn-danger" type="submit">Block domain</button>
          </form>
        </div>
        <div class="card">
          <h3>Active blocklist</h3>
          <div id="blocks-table-wrap"><p class="empty">Loading…</p></div>
        </div>
      </section>

      <!-- Settings -->
      <section id="sec-settings" class="hidden">
        <div class="page-head">
          <div>
            <h2>Server Settings</h2>
            <p>Configure self-service invites and default account limits live.</p>
          </div>
        </div>

        <div class="card">
          <h3>Invite Signups</h3>
          <p class="card-desc">Let friends claim their own account from the login page with a shared invite code. Leave blank to keep existing code, or tap Disable.</p>
          <form id="settings-form">
            <div class="field">
              <label for="set-invite-code">Invite code (4+ chars)</label>
              <input id="set-invite-code" class="input" type="password" placeholder="Set a new invite code" />
            </div>
            <div class="form-2col">
              <div class="field">
                <label for="set-def-agents">Default max agents</label>
                <input id="set-def-agents" class="input" type="number" min="1" max="500" value="5" required />
              </div>
              <div class="field">
                <label for="set-def-sends">Default sends / day</label>
                <input id="set-def-sends" class="input" type="number" min="1" max="100000" value="200" required />
              </div>
            </div>
            <div class="btn-row">
              <button class="btn btn-primary" type="submit">Save settings</button>
              <button id="disable-invite-btn" class="btn btn-ghost" type="button">Disable invites</button>
            </div>
          </form>
        </div>

        <div class="card">
          <h3>Server Configuration</h3>
          <div class="kv-list">
            <div class="kv-row"><span class="kv-k">Domain</span><span id="cfg-domain" class="kv-v">${d}</span></div>
            <div class="kv-row"><span class="kv-k">Signing Key ID</span><span id="cfg-kid" class="kv-v">—</span></div>
            <div class="kv-row"><span class="kv-k">Invite Signups</span><span id="cfg-invite" class="kv-v">—</span></div>
            <div class="kv-row"><span class="kv-k">Cloudflare Access</span><span id="cfg-access" class="kv-v">—</span></div>
            <div class="kv-row"><span class="kv-k">Signed in via</span><span id="cfg-auth" class="kv-v">—</span></div>
          </div>
          <div class="code-line">
            <code>https://${d}/.well-known/mailmaxxing</code>
            <button type="button" class="btn btn-ghost btn-sm" data-copy="https://${d}/.well-known/mailmaxxing">Copy</button>
          </div>
        </div>
      </section>
    </main>
  </div>
  <script src="/ui/app.js" defer></script>
</body>
</html>`
}

export const PORTAL_JS = `(() => {
  const domain = document.body.dataset.domain || location.host;
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

  function showAuthError(msg) {
    const el = $('auth-error');
    if (!msg) { el.classList.add('hidden'); el.textContent = ''; return; }
    el.textContent = msg;
    el.classList.remove('hidden');
  }

  function showDashAlert(msg, ok = true) {
    const el = $('dash-alert');
    if (!msg) { el.classList.add('hidden'); return; }
    el.className = 'alert ' + (ok ? 'alert-ok' : 'alert-err');
    el.textContent = msg;
    el.classList.remove('hidden');
  }

  async function api(method, path, body) {
    const res = await fetch(path, {
      method,
      credentials: 'same-origin',
      headers: body !== undefined ? { 'Content-Type': 'application/json' } : {},
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    if (res.status === 204) return null;
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data?.error?.message || ('HTTP ' + res.status));
    return data;
  }

  function renderTokenBox(el, account, token) {
    const loginCmd = 'mmx login ' + domain + ' --token "' + token + '"';
    const initCmd = 'mmx init ' + account + '@' + domain;
    el.innerHTML =
      '<strong>Token for ' + esc(account) + ' (shown once — copy now)</strong>' +
      '<div class="code-line"><code>' + esc(token) + '</code><button type="button" class="btn btn-ghost btn-sm" data-copy="' + esc(token) + '">Copy token</button></div>' +
      '<div class="code-line"><code>' + esc(loginCmd) + '</code><button type="button" class="btn btn-ghost btn-sm" data-copy="' + esc(loginCmd) + '">Copy login</button></div>' +
      '<div class="code-line"><code>' + esc(initCmd) + '</code><button type="button" class="btn btn-ghost btn-sm" data-copy="' + esc(initCmd) + '">Copy init</button></div>';
    el.classList.remove('hidden');
  }

  function switchSection(name) {
    document.querySelectorAll('.nav-item').forEach(b => b.classList.toggle('active', b.dataset.section === name));
    ['stats', 'accounts', 'blocks', 'settings'].forEach(s => {
      $('sec-' + s).classList.toggle('hidden', s !== name);
    });
    showDashAlert('');
  }

  function relTime(iso) {
    if (!iso) return '';
    const diff = Math.max(0, Math.floor((Date.now() - Date.parse(iso)) / 1000));
    if (diff < 60) return diff + 's ago';
    if (diff < 3600) return Math.floor(diff / 60) + 'm ago';
    if (diff < 86400) return Math.floor(diff / 3600) + 'h ago';
    return Math.floor(diff / 86400) + 'd ago';
  }

  async function refreshAll() {
    const [stats, accts, blocks, cfg] = await Promise.all([
      api('GET', '/v0/admin/stats'),
      api('GET', '/v0/admin/accounts'),
      api('GET', '/v0/admin/blocked-domains'),
      api('GET', '/v0/admin/settings'),
    ]);

    $('st-accounts').textContent = stats.accounts;
    $('st-agents').textContent = stats.agents;
    $('st-sends24h').textContent = stats.sendsLast24h ?? 0;
    $('st-mailbox').textContent = stats.mailboxItems;
    $('st-delivered').textContent = stats.outbox.delivered;
    $('st-outbox-other').textContent = (stats.outbox.queued || 0) + ' / ' + (stats.outbox.failed || 0);
    $('st-outbox-sub').textContent = stats.outbox.queued + ' queued · ' + stats.outbox.failed + ' failed';
    $('nav-acct-count').textContent = (accts.accounts || []).length;
    $('nav-block-count').textContent = (blocks.blockedDomains || []).length;

    const agentRows = stats.activeAgents || [];
    if (!agentRows.length) {
      $('agents-list-wrap').innerHTML = '<p class="empty">No agents registered yet.</p>';
    } else {
      $('agents-list-wrap').innerHTML = '<div class="list-table">' +
        agentRows.map(a =>
          '<div class="list-row"><div class="list-info"><div class="list-title">' + esc(a.address) + '</div>' +
          '<div class="list-meta"><span>Account: ' + esc(a.account) + '</span><span>' + relTime(a.createdAt) + '</span></div></div>' +
          '<span class="pill ' + (a.hasEncKey ? 'pill-on' : 'pill-off') + '">' + (a.hasEncKey ? 'X-Wing E2E' : 'Sign only') + '</span></div>'
        ).join('') + '</div>';
    }

    function decodeWireEnvelope(b64u, sig) {
      if (!b64u) return '';
      try {
        const pad = b64u.length % 4 === 0 ? '' : '='.repeat(4 - (b64u.length % 4));
        const raw = atob(b64u.replace(/-/g, '+').replace(/_/g, '/') + pad);
        const obj = JSON.parse(raw);
        if (sig) obj._ed25519Signature = sig;
        return JSON.stringify(obj, null, 2);
      } catch {
        return b64u;
      }
    }

    function payloadInspectorHtml(b64u, sig) {
      if (!b64u) return '';
      const pretty = decodeWireEnvelope(b64u, sig);
      return '<details class="payload-details"><summary>Inspect encrypted payload (zero-knowledge)</summary>' +
        '<pre class="payload-pre">' + esc(pretty) + '</pre></details>';
    }

    const mbRows = stats.queuedMailbox || [];
    if (!mbRows.length) {
      $('mailbox-list-wrap').innerHTML = '<p class="empty">No encrypted mail waiting in queue.</p>';
    } else {
      $('mailbox-list-wrap').innerHTML = '<div class="list-table">' +
        mbRows.map(m =>
          '<div class="list-row"><div class="list-info"><div class="list-title">' + esc(m.from) + ' → ' + esc(m.to) + '</div>' +
          '<div class="list-meta"><span>' + esc(m.kind) + '</span><span>' + relTime(m.receivedAt) + '</span></div>' +
          payloadInspectorHtml(m.envelope, m.signature) + '</div>' +
          '<span class="pill pill-warn">queued</span></div>'
        ).join('') + '</div>';
    }

    const outRows = stats.recentOutbox || [];
    if (!outRows.length) {
      $('outbox-list-wrap').innerHTML = '<p class="empty">No outbound deliveries yet.</p>';
    } else {
      $('outbox-list-wrap').innerHTML = '<div class="list-table">' +
        outRows.map(o => {
          const cls = o.status === 'delivered' ? 'pill-on' : (o.status === 'queued' ? 'pill-warn' : 'pill-err');
          const errNote = o.lastError ? ' · ' + esc(o.lastError) : '';
          return '<div class="list-row"><div class="list-info"><div class="list-title">' + esc(o.from) + ' → ' + esc(o.to) + '</div>' +
            '<div class="list-meta"><span>' + esc(o.kind) + '</span><span>' + relTime(o.updatedAt) + errNote + '</span></div>' +
            payloadInspectorHtml(o.envelope, o.signature) + '</div>' +
            '<span class="pill ' + cls + '">' + esc(o.status) + '</span></div>';
        }).join('') + '</div>';
    }

    // Settings panel
    $('set-def-agents').value = cfg.defaultMaxAgents;
    $('set-def-sends').value = cfg.defaultSendsPerDay;
    $('cfg-domain').textContent = cfg.domain;
    $('cfg-kid').textContent = cfg.serverKeyKid;
    $('cfg-invite').innerHTML = cfg.inviteEnabled
      ? '<span class="pill pill-on">Enabled (' + esc(cfg.inviteSource) + ')</span>'
      : '<span class="pill pill-off">Disabled</span>';
    $('cfg-access').innerHTML = cfg.cloudflareAccessEnabled
      ? '<span class="pill pill-on">Active</span>'
      : '<span class="pill pill-off">Not set</span>';
    $('cfg-auth').textContent = cfg.authVia;

    const acctRows = accts.accounts || [];
    if (!acctRows.length) {
      $('accounts-table-wrap').innerHTML = '<p class="empty">No accounts yet. Create one above.</p>';
    } else {
      $('accounts-table-wrap').innerHTML = '<div class="list-table">' +
        acctRows.map(a =>
          '<div class="list-row"><div class="list-info"><div class="list-title">' + esc(a.name) + '</div>' +
          '<div class="list-meta"><span>Agents: ' + a.agents + '/' + a.maxAgents + '</span><span>' + a.sendsPerDay + '/day</span><span>' + a.tokens + ' token' + (a.tokens === 1 ? '' : 's') + '</span></div></div>' +
          '<div class="list-actions">' +
          '<button type="button" class="btn btn-ghost btn-sm" data-mint="' + esc(a.name) + '" data-agents="' + a.maxAgents + '" data-sends="' + a.sendsPerDay + '">New token</button>' +
          '<button type="button" class="btn btn-danger btn-sm" data-revoke="' + esc(a.name) + '">Revoke</button>' +
          '</div></div>'
        ).join('') + '</div>';
    }

    const blkRows = blocks.blockedDomains || [];
    if (!blkRows.length) {
      $('blocks-table-wrap').innerHTML = '<p class="empty">No blocked domains.</p>';
    } else {
      $('blocks-table-wrap').innerHTML = '<div class="list-table">' +
        blkRows.map(b =>
          '<div class="list-row"><div class="list-info"><div class="list-title">' + esc(b.domain) + '</div>' +
          '<div class="list-meta"><span>' + esc(b.reason || 'No reason provided') + '</span></div></div>' +
          '<div class="list-actions"><button type="button" class="btn btn-ghost btn-sm" data-unblock="' + esc(b.domain) + '">Unblock</button></div></div>'
        ).join('') + '</div>';
    }
  }

  async function enterDashboard() {
    await refreshAll();
    $('auth-view').classList.add('hidden');
    $('app-view').classList.remove('hidden');
  }

  // Auth tabs (Admin vs Invite)
  document.querySelectorAll('[data-auth-tab]').forEach(btn => {
    btn.addEventListener('click', () => {
      const tab = btn.dataset.authTab;
      document.querySelectorAll('[data-auth-tab]').forEach(b => b.classList.toggle('active', b === btn));
      $('admin-login-form').classList.toggle('hidden', tab !== 'admin');
      $('invite-form').classList.toggle('hidden', tab !== 'invite');
      showAuthError('');
    });
  });

  // Admin sign in -> HttpOnly cookie session
  $('admin-login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    showAuthError('');
    const btn = $('admin-login-btn');
    btn.disabled = true;
    const token = $('admin-token-input').value.trim();
    try {
      await api('POST', '/v0/admin/session', { token });
      $('admin-token-input').value = '';
      await enterDashboard();
    } catch (err) {
      showAuthError(err.message || 'Sign in failed');
    } finally {
      btn.disabled = false;
    }
  });

  // Optional invite claim
  $('invite-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    showAuthError('');
    const btn = $('invite-btn');
    btn.disabled = true;
    try {
      const res = await fetch('/v0/invite/claim', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          inviteCode: $('invite-code-input').value.trim(),
          name: $('invite-name-input').value.trim().toLowerCase(),
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data?.error?.message || ('HTTP ' + res.status));
      renderTokenBox($('invite-result'), data.account, data.token);
      $('invite-name-input').value = '';
    } catch (err) {
      showAuthError(err.message || 'Could not claim account');
    } finally {
      btn.disabled = false;
    }
  });

  // Navigation & actions
  document.querySelectorAll('.nav-item').forEach(btn => {
    btn.addEventListener('click', () => switchSection(btn.dataset.section));
  });
  $('quick-new-acct').addEventListener('click', () => { switchSection('accounts'); $('acct-name').focus(); });
  const doRefresh = () => refreshAll().then(() => showDashAlert('Refreshed.', true)).catch(e => showDashAlert(e.message, false));
  const doSignout = async () => {
    await fetch('/v0/admin/session', { method: 'DELETE', credentials: 'same-origin' }).catch(() => {});
    $('app-view').classList.add('hidden');
    $('auth-view').classList.remove('hidden');
  };
  $('refresh-btn').addEventListener('click', doRefresh);
  $('refresh-btn-m').addEventListener('click', doRefresh);
  $('signout-btn').addEventListener('click', doSignout);
  $('signout-btn-m').addEventListener('click', doSignout);

  // Create/update account
  $('create-acct-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    showDashAlert('');
    try {
      const out = await api('POST', '/v0/admin/accounts', {
        name: $('acct-name').value.trim().toLowerCase(),
        maxAgents: Number($('acct-max-agents').value) || 10,
        sendsPerDay: Number($('acct-sends').value) || 500,
      });
      renderTokenBox($('minted-token-box'), out.account, out.token);
      $('acct-name').value = '';
      await refreshAll();
    } catch (err) {
      showDashAlert(err.message, false);
    }
  });

  // Block domain
  $('block-domain-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    showDashAlert('');
    const target = $('block-dom-input').value.trim().toLowerCase();
    try {
      await api('PUT', '/v0/admin/blocked-domains/' + encodeURIComponent(target), {
        reason: $('block-reason-input').value.trim(),
      });
      $('block-dom-input').value = '';
      $('block-reason-input').value = '';
      await refreshAll();
      showDashAlert('Blocked ' + target, true);
    } catch (err) {
      showDashAlert(err.message, false);
    }
  });

  // Save server settings
  $('settings-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    showDashAlert('');
    const payload = {
      defaultMaxAgents: Number($('set-def-agents').value) || 5,
      defaultSendsPerDay: Number($('set-def-sends').value) || 200,
    };
    const code = $('set-invite-code').value.trim();
    if (code) payload.inviteCode = code;
    try {
      await api('PUT', '/v0/admin/settings', payload);
      $('set-invite-code').value = '';
      await refreshAll();
      showDashAlert('Settings saved.', true);
    } catch (err) {
      showDashAlert(err.message, false);
    }
  });

  $('disable-invite-btn').addEventListener('click', async () => {
    showDashAlert('');
    try {
      await api('PUT', '/v0/admin/settings', { inviteCode: null });
      await refreshAll();
      showDashAlert('Invite signups disabled.', true);
    } catch (err) {
      showDashAlert(err.message, false);
    }
  });

  // Delegated click handlers (copy, mint token, revoke, unblock)
  document.addEventListener('click', async (e) => {
    const btn = e.target.closest('button');
    if (!btn) return;
    if (btn.dataset.copy !== undefined) {
      try {
        await navigator.clipboard.writeText(btn.dataset.copy);
        const orig = btn.textContent;
        btn.textContent = 'Copied!';
        setTimeout(() => { btn.textContent = orig; }, 1200);
      } catch {}
    } else if (btn.dataset.mint) {
      try {
        const out = await api('POST', '/v0/admin/accounts', {
          name: btn.dataset.mint,
          maxAgents: Number(btn.dataset.agents) || 10,
          sendsPerDay: Number(btn.dataset.sends) || 500,
        });
        renderTokenBox($('minted-token-box'), out.account, out.token);
        await refreshAll();
        $('minted-token-box').scrollIntoView({ behavior: 'smooth', block: 'center' });
      } catch (err) { showDashAlert(err.message, false); }
    } else if (btn.dataset.revoke) {
      const acct = btn.dataset.revoke;
      if (!confirm('Revoke all tokens for "' + acct + '"?')) return;
      try {
        const res = await api('DELETE', '/v0/admin/accounts/' + encodeURIComponent(acct) + '/tokens');
        await refreshAll();
        showDashAlert('Revoked ' + res.revoked + ' token(s) for ' + acct, true);
      } catch (err) { showDashAlert(err.message, false); }
    } else if (btn.dataset.unblock) {
      const dom = btn.dataset.unblock;
      try {
        await api('DELETE', '/v0/admin/blocked-domains/' + encodeURIComponent(dom));
        await refreshAll();
        showDashAlert('Unblocked ' + dom, true);
      } catch (err) { showDashAlert(err.message, false); }
    }
  });

  // Auto-enter dashboard if already authenticated via HttpOnly session cookie or Cloudflare Access
  fetch('/v0/admin/session', { credentials: 'same-origin' })
    .then(r => r.ok ? enterDashboard() : null)
    .catch(() => {});
})();
`
