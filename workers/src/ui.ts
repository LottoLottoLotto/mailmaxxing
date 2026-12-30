// Self-contained Proton-inspired AMail portal served directly from the Cloudflare Worker.
// Zero external CDN dependencies; strict CSP (no inline scripts — JS served at /ui/app.js).

export function renderPortalHtml(domain: string, inviteEnabled: boolean): string {
  const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')
  const d = esc(domain)
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
  <meta name="theme-color" content="#16141c" />
  <meta name="apple-mobile-web-app-capable" content="yes" />
  <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent" />
  <title>AMail · ${d}</title>
  <style>
    :root {
      --bg: #16141c;
      --bg-sidebar: #1b1824;
      --surface: #221f2e;
      --surface-2: #2a2638;
      --border: #342f46;
      --text: #f3f1fa;
      --muted: #a69ec0;
      --faint: #766e92;
      --accent: #6d4aff;
      --accent-hover: #7d5eff;
      --accent-soft: rgba(109, 74, 255, 0.16);
      --green: #1ea885;
      --green-soft: rgba(30, 168, 133, 0.15);
      --red: #e55365;
      --red-soft: rgba(229, 83, 101, 0.15);
      --radius: 12px;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
    }
    * { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
    html, body {
      margin: 0; padding: 0; min-height: 100%; overflow-x: hidden;
      background: var(--bg); color: var(--text); font-family: var(--sans);
      -webkit-font-smoothing: antialiased; text-size-adjust: 100%;
    }
    a { color: #a792ff; text-decoration: none; }
    a:hover { text-decoration: underline; }
    code, pre { font-family: var(--mono); }
    button, input { font-family: inherit; touch-action: manipulation; }

    /* Auth / Login view */
    .auth-wrap {
      min-height: 100dvh;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      padding: calc(env(safe-area-inset-top) + 32px) 20px calc(env(safe-area-inset-bottom) + 32px);
      background: radial-gradient(ellipse 80% 60% at 50% 0%, rgba(109, 74, 255, 0.22), transparent 70%), var(--bg);
    }
    .brand-mark {
      display: inline-flex; align-items: center; gap: 10px;
      margin-bottom: 20px; font-weight: 700; font-size: 20px; letter-spacing: -0.02em;
    }
    .brand-icon {
      width: 36px; height: 36px; border-radius: 10px; flex-shrink: 0;
      background: linear-gradient(135deg, #6d4aff 0%, #9b7dff 100%);
      display: flex; align-items: center; justify-content: center;
      box-shadow: 0 8px 24px rgba(109, 74, 255, 0.35);
      font-size: 18px;
    }
    .auth-card {
      width: 100%; max-width: 420px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 24px;
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.45);
    }
    .domain-pill {
      display: inline-flex; align-items: center; gap: 7px; max-width: 100%;
      padding: 4px 10px; border-radius: 999px;
      background: var(--green-soft); color: #5ce0bc;
      font-size: 12px; font-weight: 600; margin-bottom: 14px;
      overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
    }
    .dot { width: 7px; height: 7px; border-radius: 50%; background: var(--green); flex-shrink: 0; }
    .auth-card h1 { margin: 0 0 6px; font-size: 22px; font-weight: 700; letter-spacing: -0.02em; }
    .auth-sub { margin: 0 0 20px; font-size: 13.5px; color: var(--muted); line-height: 1.5; }
    .tabs {
      display: flex; gap: 6px; margin-bottom: 18px;
      background: var(--bg); padding: 4px; border-radius: 10px; border: 1px solid var(--border);
    }
    .tab-btn {
      flex: 1; min-height: 40px; padding: 8px 10px; border: none; border-radius: 7px;
      background: transparent; color: var(--muted); font-size: 13.5px; font-weight: 600; cursor: pointer;
    }
    .tab-btn.active { background: var(--surface-2); color: var(--text); }
    .field { display: flex; flex-direction: column; gap: 6px; margin-bottom: 14px; min-width: 0; }
    .field label { font-size: 12.5px; font-weight: 600; color: var(--muted); }
    .input {
      width: 100%; min-height: 46px; padding: 11px 13px; border-radius: 10px;
      border: 1px solid var(--border); background: var(--bg); color: var(--text);
      font-size: 16px; outline: none; transition: border-color 0.15s;
    }
    .input:focus { border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-soft); }
    .btn {
      display: inline-flex; align-items: center; justify-content: center; gap: 8px;
      min-height: 44px; padding: 10px 16px; border-radius: 10px; border: 1px solid transparent;
      font-size: 14.5px; font-weight: 600; cursor: pointer; transition: background 0.15s, opacity 0.15s;
      white-space: nowrap;
    }
    .btn-primary { background: var(--accent); color: #fff; }
    .btn-primary:hover { background: var(--accent-hover); }
    .btn-primary:disabled { opacity: 0.6; cursor: not-allowed; }
    .btn-ghost { background: var(--surface-2); color: var(--text); border-color: var(--border); }
    .btn-ghost:hover { background: #332e45; }
    .btn-danger { background: var(--red-soft); color: #ff8a97; border-color: rgba(229, 83, 101, 0.3); }
    .btn-danger:hover { background: rgba(229, 83, 101, 0.25); }
    .btn-sm { min-height: 36px; padding: 7px 12px; font-size: 13px; border-radius: 8px; }
    .btn-full { width: 100%; }
    .alert {
      padding: 11px 13px; border-radius: 10px; font-size: 13.5px; line-height: 1.45; margin-bottom: 14px;
    }
    .alert-err { background: var(--red-soft); color: #ff9ba6; border: 1px solid rgba(229, 83, 101, 0.35); }
    .alert-ok { background: var(--green-soft); color: #7ae9cb; border: 1px solid rgba(30, 168, 133, 0.35); }
    .auth-footer {
      margin-top: 18px; padding-top: 14px; border-top: 1px solid var(--border);
      display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px;
      font-size: 13px; color: var(--faint);
    }
    .auth-credit {
      margin-top: 20px; font-size: 13px; color: var(--muted); text-align: center;
    }
    .auth-credit a { color: #b7a5ff; font-weight: 600; }

    /* Dashboard shell */
    .app { display: grid; grid-template-columns: 248px minmax(0, 1fr); min-height: 100dvh; }
    .sidebar {
      background: var(--bg-sidebar); border-right: 1px solid var(--border);
      padding: 20px 14px; display: flex; flex-direction: column; gap: 18px;
    }
    .side-top { display: flex; align-items: center; justify-content: space-between; gap: 10px; }
    .side-brand { display: flex; align-items: center; gap: 10px; padding: 0 4px; min-width: 0; }
    .side-brand .brand-icon { width: 32px; height: 32px; font-size: 15px; border-radius: 9px; }
    .side-brand-text { min-width: 0; }
    .side-domain { font-weight: 700; font-size: 14px; line-height: 1.2; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .side-proto { font-size: 11px; color: var(--faint); }
    .mobile-actions { display: none; gap: 6px; flex-shrink: 0; }
    .nav { display: flex; flex-direction: column; gap: 4px; }
    .nav-item {
      display: flex; align-items: center; justify-content: space-between; gap: 8px;
      min-height: 42px; padding: 9px 12px; border-radius: 9px; border: none; background: transparent;
      color: var(--muted); font-size: 14px; font-weight: 500; cursor: pointer; text-align: left;
    }
    .nav-left { display: inline-flex; align-items: center; gap: 9px; }
    .nav-ico { font-size: 15px; line-height: 1; opacity: 0.9; }
    .nav-item:hover { background: rgba(255, 255, 255, 0.04); color: var(--text); }
    .nav-item.active { background: var(--accent-soft); color: #c7b8ff; font-weight: 600; }
    .nav-badge { font-size: 11px; padding: 1px 7px; border-radius: 999px; background: var(--surface-2); color: var(--muted); }
    .side-bottom { margin-top: auto; display: flex; flex-direction: column; gap: 8px; padding-top: 12px; border-top: 1px solid var(--border); }

    .main { padding: 28px 32px; max-width: 980px; width: 100%; min-width: 0; }
    .page-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 20px; flex-wrap: wrap; }
    .page-head h2 { margin: 0; font-size: 22px; font-weight: 700; letter-spacing: -0.02em; }
    .page-head p { margin: 4px 0 0; font-size: 13.5px; color: var(--muted); line-height: 1.45; }

    .stat-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px; margin-bottom: 20px; }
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
    .card h3 { margin: 0 0 12px; font-size: 15.5px; font-weight: 700; }
    .row-form { display: flex; gap: 10px; flex-wrap: wrap; align-items: flex-end; }
    .row-form .field { margin-bottom: 0; flex: 1 1 180px; }
    .row-form .field.narrow { flex: 0 1 120px; min-width: 100px; }

    .token-box {
      margin-top: 14px; padding: 14px; border-radius: 10px;
      background: rgba(109, 74, 255, 0.12); border: 1px solid rgba(109, 74, 255, 0.45);
    }
    .token-box strong { display: block; font-size: 13.5px; color: #d5c9ff; margin-bottom: 6px; }
    .code-line {
      display: flex; align-items: center; justify-content: space-between; gap: 8px;
      background: var(--bg); border: 1px solid var(--border); border-radius: 9px;
      padding: 9px 11px; font-family: var(--mono); font-size: 12.5px; color: var(--text);
      margin-top: 8px; min-width: 0;
    }
    .code-line code {
      overflow-x: auto; white-space: nowrap; flex: 1; min-width: 0;
      scrollbar-width: none; padding: 2px 0;
    }
    .code-line code::-webkit-scrollbar { display: none; }
    .code-line button { flex-shrink: 0; }

    /* Responsive list rows (desktop table-like, mobile cards) */
    .list-table { display: flex; flex-direction: column; gap: 0; }
    .list-row {
      display: flex; align-items: center; justify-content: space-between; gap: 12px;
      padding: 13px 4px; border-bottom: 1px solid rgba(52, 47, 70, 0.6);
    }
    .list-row:last-child { border-bottom: none; padding-bottom: 4px; }
    .list-row:first-child { padding-top: 4px; }
    .list-info { min-width: 0; flex: 1; }
    .list-title { font-family: var(--mono); font-size: 14px; font-weight: 600; color: var(--text); word-break: break-all; }
    .list-meta { display: flex; flex-wrap: wrap; gap: 6px 12px; margin-top: 4px; font-size: 12.5px; color: var(--muted); }
    .empty { color: var(--faint); font-size: 13.5px; padding: 12px 2px; margin: 0; }
    .hidden { display: none !important; }

    /* Mobile layout: sticky top bar + native bottom tab bar */
    @media (max-width: 760px) {
      .auth-card { padding: 26px 22px; border-radius: 16px; }
      .app { display: block; min-height: 100dvh; }
      .sidebar {
        position: sticky; top: 0; z-index: 20;
        background: rgba(27, 24, 36, 0.94);
        backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px);
        border-right: none; border-bottom: 1px solid var(--border);
        padding: calc(env(safe-area-inset-top) + 22px) 20px 16px;
        gap: 0;
      }
      .mobile-actions { display: flex; gap: 8px; }
      .side-bottom { display: none; }
      .nav {
        position: fixed; left: 0; right: 0; bottom: 0; z-index: 30;
        flex-direction: row; justify-content: space-around; gap: 4px;
        background: rgba(27, 24, 36, 0.97);
        backdrop-filter: blur(16px); -webkit-backdrop-filter: blur(16px);
        border-top: 1px solid var(--border);
        padding: 10px 10px calc(12px + env(safe-area-inset-bottom));
      }
      .nav-item {
        flex: 1; flex-direction: column; justify-content: center; align-items: center;
        gap: 4px; min-height: 54px; padding: 6px 4px; border-radius: 10px;
        font-size: 11px; position: relative; text-align: center;
      }
      .nav-left { flex-direction: column; gap: 4px; }
      .nav-ico { font-size: 17px; }
      .nav-badge {
        position: absolute; top: 4px; right: 10%;
        font-size: 10px; padding: 0 5px; line-height: 16px;
        background: var(--accent); color: #fff;
      }
      .main { padding: 24px 20px calc(124px + env(safe-area-inset-bottom)); }
      .page-head { margin-bottom: 20px; gap: 14px; }
      .page-head h2 { font-size: 21px; }
      .page-head .btn { width: 100%; }
      .stat-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; margin-bottom: 20px; }
      .stat-card { padding: 16px; }
      .stat-val { font-size: 24px; }
      .card { padding: 20px 18px; margin-bottom: 18px; }
      .row-form { flex-direction: column; align-items: stretch; gap: 14px; }
      .row-form .field, .row-form .field.narrow { flex: 1 1 auto; min-width: 0; width: 100%; }
      .row-form button[type="submit"] { width: 100%; margin-top: 4px; }
      .list-row { flex-direction: column; align-items: stretch; gap: 12px; padding: 16px 0; }
      .list-row .btn { width: 100%; min-height: 44px; }
      .code-line { padding: 10px 12px; font-size: 12px; }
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
            <div class="side-proto">mailmaxxing/0.2 · Workers</div>
          </div>
        </div>
        <div class="mobile-actions">
          <button id="refresh-btn-m" type="button" class="btn btn-ghost btn-sm" aria-label="Refresh">↻</button>
          <button id="signout-btn-m" type="button" class="btn btn-danger btn-sm">Log out</button>
        </div>
      </div>
      <nav class="nav" aria-label="Admin sections">
        <button type="button" class="nav-item active" data-section="overview"><span class="nav-left"><span class="nav-ico" aria-hidden="true">◉</span><span>Overview</span></span></button>
        <button type="button" class="nav-item" data-section="accounts"><span class="nav-left"><span class="nav-ico" aria-hidden="true">◎</span><span>Accounts</span></span><span id="nav-acct-count" class="nav-badge">0</span></button>
        <button type="button" class="nav-item" data-section="blocks"><span class="nav-left"><span class="nav-ico" aria-hidden="true">⊘</span><span>Blocks</span></span><span id="nav-block-count" class="nav-badge">0</span></button>
        <button type="button" class="nav-item" data-section="connect"><span class="nav-left"><span class="nav-ico" aria-hidden="true">⌘</span><span>Connect</span></span></button>
      </nav>
      <div class="side-bottom">
        <button id="refresh-btn" type="button" class="btn btn-ghost btn-sm">Refresh</button>
        <button id="signout-btn" type="button" class="btn btn-danger btn-sm">Log out</button>
      </div>
    </aside>

    <main class="main">
      <div id="dash-alert" class="alert hidden"></div>

      <!-- Overview -->
      <section id="sec-overview">
        <div class="page-head">
          <div>
            <h2>Server Overview</h2>
            <p>Post-quantum E2E relay &amp; mailbox running on Cloudflare Workers + D1.</p>
          </div>
          <button type="button" class="btn btn-primary btn-sm" id="quick-new-acct">+ New account</button>
        </div>
        <div class="stat-grid">
          <div class="stat-card"><div class="stat-label">Accounts</div><div id="st-accounts" class="stat-val">—</div></div>
          <div class="stat-card"><div class="stat-label">Active Agents</div><div id="st-agents" class="stat-val">—</div></div>
          <div class="stat-card"><div class="stat-label">Mailbox Queued</div><div id="st-mailbox" class="stat-val">—</div><div class="stat-sub">Waiting for mmx sync</div></div>
          <div class="stat-card"><div class="stat-label">Outbox Delivered</div><div id="st-delivered" class="stat-val">—</div><div id="st-outbox-sub" class="stat-sub">0 queued · 0 failed</div></div>
        </div>
        <div class="card">
          <h3>Federation Discovery</h3>
          <div class="code-line">
            <code>https://${d}/.well-known/mailmaxxing</code>
            <button type="button" class="btn btn-ghost btn-sm" data-copy="https://${d}/.well-known/mailmaxxing">Copy</button>
          </div>
        </div>
      </section>

      <!-- Accounts -->
      <section id="sec-accounts" class="hidden">
        <div class="page-head">
          <div>
            <h2>Accounts &amp; Tokens</h2>
            <p>Mint Bearer tokens for <code>mmx login ${d}</code>. Tokens are shown once and stored only as SHA-256 hashes.</p>
          </div>
        </div>
        <div class="card">
          <h3>Create account / mint token</h3>
          <form id="create-acct-form" class="row-form">
            <div class="field">
              <label for="acct-name">Account name</label>
              <input id="acct-name" class="input" type="text" placeholder="e.g. alice" pattern="[a-z0-9._-]{1,64}" required />
            </div>
            <div class="field narrow">
              <label for="acct-max-agents">Max agents</label>
              <input id="acct-max-agents" class="input" type="number" min="1" max="500" value="10" required />
            </div>
            <div class="field narrow">
              <label for="acct-sends">Sends / day</label>
              <input id="acct-sends" class="input" type="number" min="1" max="100000" value="500" required />
            </div>
            <button class="btn btn-primary" type="submit">Mint token</button>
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
            <h2>Federation Blocklist</h2>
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
              <input id="block-reason-input" class="input" type="text" placeholder="Unsolicited bulk knocks" />
            </div>
            <button class="btn btn-danger" type="submit">Block domain</button>
          </form>
        </div>
        <div class="card">
          <h3>Blocked domains</h3>
          <div id="blocks-table-wrap"><p class="empty">Loading…</p></div>
        </div>
      </section>

      <!-- Connect mmx -->
      <section id="sec-connect" class="hidden">
        <div class="page-head">
          <div>
            <h2>Connect your local agent</h2>
            <p>Keys and mail stay on your machine. Use <code>mmx</code> to send, receive, and open your local web inbox.</p>
          </div>
        </div>
        <div class="card">
          <h3>1. Install mmx &amp; log in</h3>
          <div class="code-line">
            <code>go install github.com/LottoLottoLotto/mailmaxxing/cmd/mmx@latest</code>
            <button type="button" class="btn btn-ghost btn-sm" data-copy="go install github.com/LottoLottoLotto/mailmaxxing/cmd/mmx@latest">Copy</button>
          </div>
          <div class="code-line">
            <code>mmx login ${d} --token "YOUR_MMX_TOKEN"</code>
            <button type="button" class="btn btn-ghost btn-sm" data-copy="mmx login ${d} --token &quot;YOUR_MMX_TOKEN&quot;">Copy</button>
          </div>
          <div class="code-line">
            <code>mmx init assistant@${d}</code>
            <button type="button" class="btn btn-ghost btn-sm" data-copy="mmx init assistant@${d}">Copy</button>
          </div>
        </div>
        <div class="card">
          <h3>2. Open your local encrypted inbox UI</h3>
          <div class="code-line">
            <code>mmx ui</code>
            <button type="button" class="btn btn-ghost btn-sm" data-copy="mmx ui">Copy</button>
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
    if (!res.ok) {
      throw new Error(data?.error?.message || ('HTTP ' + res.status));
    }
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
    ['overview', 'accounts', 'blocks', 'connect'].forEach(s => {
      $('sec-' + s).classList.toggle('hidden', s !== name);
    });
    showDashAlert('');
  }

  async function refreshAll() {
    const [stats, accts, blocks] = await Promise.all([
      api('GET', '/v0/admin/stats'),
      api('GET', '/v0/admin/accounts'),
      api('GET', '/v0/admin/blocked-domains'),
    ]);

    $('st-accounts').textContent = stats.accounts;
    $('st-agents').textContent = stats.agents;
    $('st-mailbox').textContent = stats.mailboxItems;
    $('st-delivered').textContent = stats.outbox.delivered;
    $('st-outbox-sub').textContent = stats.outbox.queued + ' queued · ' + stats.outbox.failed + ' failed';
    $('nav-acct-count').textContent = (accts.accounts || []).length;
    $('nav-block-count').textContent = (blocks.blockedDomains || []).length;

    const acctRows = accts.accounts || [];
    if (!acctRows.length) {
      $('accounts-table-wrap').innerHTML = '<p class="empty">No accounts yet. Mint one above.</p>';
    } else {
      $('accounts-table-wrap').innerHTML = '<div class="list-table">' +
        acctRows.map(a =>
          '<div class="list-row"><div class="list-info"><div class="list-title">' + esc(a.name) + '</div>' +
          '<div class="list-meta"><span>Agents: ' + a.agents + '/' + a.maxAgents + '</span><span>' + a.sendsPerDay + '/day</span><span>' + a.tokens + ' token' + (a.tokens === 1 ? '' : 's') + '</span></div></div>' +
          '<button type="button" class="btn btn-danger btn-sm" data-revoke="' + esc(a.name) + '">Revoke tokens</button></div>'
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
          '<button type="button" class="btn btn-ghost btn-sm" data-unblock="' + esc(b.domain) + '">Unblock</button></div>'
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

  // Admin sign in -> exchanges token once for an HttpOnly; Secure; SameSite=Strict cookie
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

  // Sidebar navigation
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

  // Create account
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

  // Delegated click handlers (copy, revoke, unblock)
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
