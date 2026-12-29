'use strict';

const CSRF = document.querySelector('meta[name="mmx-csrf"]')?.content || '';
let state = null;
let activeTab = 'inbox';
let composeDraft = { to: '', threadId: '', replyTo: '' };

function el(tag, attrs, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else if (k === 'class') n.className = v;
    else n.setAttribute(k, v === true ? '' : String(v));
  }
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    n.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return n;
}

function toast(msg, isErr) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.className = 'toast' + (isErr ? ' err' : '');
  t.hidden = false;
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { t.hidden = true; }, isErr ? 7000 : 3500);
}

async function post(path, body) {
  const r = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-MMX-CSRF': CSRF },
    body: JSON.stringify(body || {}),
  });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || `Request failed (${r.status})`);
  return data;
}

function fmtTime(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  if (isNaN(d)) return '';
  return d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

function pill(text, cls) { return el('span', { class: 'pill ' + (cls || '') }, text); }

function typePill(t) {
  const map = { knock: 'pri', accepted: 'ok', answered: 'ok', notify: '', escalate: 'warn', key_changed: 'err', invalid: 'err', unexpected: 'warn' };
  return pill(t || 'event', map[t] || '');
}

async function refresh(renderNow = true) {
  try {
    const r = await fetch('/api/state', { cache: 'no-store' });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    state = await r.json();
    updateChrome();
    if (renderNow) render();
  } catch (e) {
    toast('Could not load inbox: ' + e.message, true);
  }
}

function updateChrome() {
  if (!state) return;
  document.getElementById('agent-addr').textContent = state.address || '';
  document.getElementById('agent-fp').textContent = state.fingerprint ? 'fp: ' + state.fingerprint : '';
  const dot = document.getElementById('live-dot');
  dot.textContent = state.serving ? 'live' : 'manual sync';
  dot.className = 'live-pill' + (state.serving ? ' on' : '');

  const setBadge = (id, count) => {
    const b = document.getElementById(id);
    b.textContent = String(count);
    b.hidden = !count;
  };
  setBadge('badge-requests', (state.requests || []).length);
  setBadge('badge-approvals', (state.approvals || []).length);
  setBadge('badge-contacts', (state.contacts || []).filter(c => !c.blocked).length);
}

function setTab(tab) {
  activeTab = tab;
  for (const b of document.querySelectorAll('#nav button')) {
    b.classList.toggle('active', b.dataset.tab === tab);
  }
  render();
}

function render() {
  const main = document.getElementById('main');
  if (!state) { main.replaceChildren(el('div', { class: 'empty' }, 'Loading…')); return; }
  if (activeTab === 'inbox') main.replaceChildren(renderInbox());
  else if (activeTab === 'requests') main.replaceChildren(renderRequests());
  else if (activeTab === 'approvals') main.replaceChildren(renderApprovals());
  else if (activeTab === 'contacts') main.replaceChildren(renderContacts());
  else if (activeTab === 'compose') main.replaceChildren(renderCompose());
}

function renderInbox() {
  const log = state.log || [];
  const list = log.length === 0
    ? el('div', { class: 'empty' }, 'No messages yet. Share your AMail address or send a knock from Compose / Knock.')
    : el('div', { class: 'list' }, log.map(e => {
        const isContact = (state.contacts || []).some(c => c.address === e.from && !c.blocked);
        return el('div', { class: 'card' },
          el('div', { class: 'card-top' },
            el('div', { class: 'row' },
              typePill(e.type),
              el('strong', { class: 'mono' }, e.from || '(system)'),
              e.audience === 'person' ? pill('person-only', 'pri') : null,
            ),
            el('span', { class: 'faint' }, fmtTime(e.time)),
          ),
          e.text ? el('div', { class: 'msg-body' }, e.text) : null,
          e.reply ? el('div', { class: 'reply-box' }, 'Auto-reply: ' + e.reply) : null,
          e.note ? el('div', { class: 'muted' }, e.note) : null,
          isContact && e.from ? el('div', { class: 'row' },
            el('button', {
              type: 'button', class: 'btn secondary',
              onclick: () => {
                composeDraft = { to: e.from, threadId: e.threadId || '', replyTo: e.id || '' };
                setTab('compose');
              },
            }, 'Reply'),
          ) : null,
        );
      }));
  return el('div', {},
    el('div', { class: 'page-head' }, el('h1', {}, 'Inbox & Activity')),
    list,
  );
}

function renderRequests() {
  const reqs = state.requests || [];
  const list = reqs.length === 0
    ? el('div', { class: 'empty' }, 'No pending contact requests.')
    : el('div', { class: 'list' }, reqs.map(r => {
        const routeSel = el('select', {},
          ['notify', 'answer', 'escalate'].map(v => el('option', { value: v }, 'Route: ' + v)));
        return el('div', { class: 'card' },
          el('div', { class: 'card-top' },
            el('strong', { class: 'mono' }, r.address),
            el('span', { class: 'faint' }, fmtTime(r.receivedAt)),
          ),
          r.intro ? el('div', { class: 'msg-body' }, r.intro) : el('div', { class: 'muted' }, '(no intro note)'),
          el('div', { class: 'faint mono' }, 'fingerprint: ' + (r.fingerprint || '–')),
          el('div', { class: 'row' },
            routeSel,
            el('button', {
              type: 'button', class: 'btn',
              onclick: async () => {
                try {
                  await post('/api/accept', { address: r.address, route: routeSel.value });
                  toast(`Accepted ${r.address} (${routeSel.value})`);
                  refresh();
                } catch (e) { toast(e.message, true); }
              },
            }, 'Accept'),
            el('button', {
              type: 'button', class: 'btn secondary',
              onclick: async () => {
                try {
                  await post('/api/decline', { address: r.address, block: false });
                  toast(`Declined ${r.address}`);
                  refresh();
                } catch (e) { toast(e.message, true); }
              },
            }, 'Decline'),
            el('button', {
              type: 'button', class: 'btn danger',
              onclick: async () => {
                try {
                  await post('/api/decline', { address: r.address, block: true });
                  toast(`Declined & blocked ${r.address}`);
                  refresh();
                } catch (e) { toast(e.message, true); }
              },
            }, 'Decline & Block'),
          ),
        );
      }));
  return el('div', {},
    el('div', { class: 'page-head' }, el('h1', {}, 'Contact Requests')),
    list,
  );
}

function renderApprovals() {
  const list = state.approvals || [];
  const content = list.length === 0
    ? el('div', { class: 'empty' }, 'No escalated messages waiting for your approval.')
    : el('div', { class: 'list' }, list.map(a => el('div', { class: 'card' },
        el('div', { class: 'card-top' },
          el('div', { class: 'row' }, pill('escalate', 'warn'), el('strong', { class: 'mono' }, a.from)),
          el('span', { class: 'faint' }, fmtTime(a.receivedAt)),
        ),
        a.triage && a.triage.question ? el('div', { class: 'muted' }, 'Summary: ' + a.triage.question) : null,
        el('div', { class: 'msg-body' }, a.text || ''),
        el('div', { class: 'row' },
          el('button', {
            type: 'button', class: 'btn',
            onclick: async () => {
              try {
                await post('/api/approve', { id: a.id });
                toast('Approved and sent reply');
                refresh();
              } catch (e) { toast(e.message, true); }
            },
          }, 'Approve'),
          el('button', {
            type: 'button', class: 'btn danger',
            onclick: async () => {
              try {
                await post('/api/reject', { id: a.id });
                toast('Rejected');
                refresh();
              } catch (e) { toast(e.message, true); }
            },
          }, 'Reject'),
        ),
      )));
  return el('div', {},
    el('div', { class: 'page-head' }, el('h1', {}, 'Pending Approvals')),
    content,
  );
}

function renderContacts() {
  const contacts = state.contacts || [];
  const list = contacts.length === 0
    ? el('div', { class: 'empty' }, 'No contacts yet. Send a knock or accept a request.')
    : el('div', { class: 'list' }, contacts.map(c => {
        const routeSel = el('select', {
          onchange: async (ev) => {
            try {
              await post('/api/route', { address: c.address, route: ev.target.value, raw: c.rawToModel });
              toast(`Updated ${c.address} -> ${ev.target.value}`);
              refresh();
            } catch (e) { toast(e.message, true); }
          },
        }, ['notify', 'answer', 'escalate'].map(r => el('option', { value: r, selected: c.route === r }, r)));
        return el('div', { class: 'card' },
          el('div', { class: 'card-top' },
            el('div', { class: 'row' },
              el('strong', { class: 'mono' }, c.address),
              c.blocked ? pill('blocked', 'err') : pill(c.route || 'notify', c.route === 'answer' ? 'ok' : c.route === 'escalate' ? 'warn' : ''),
            ),
            el('span', { class: 'faint mono' }, c.fingerprint || ''),
          ),
          el('div', { class: 'row' },
            !c.blocked ? el('label', { class: 'muted' }, 'Route: ', routeSel) : null,
            !c.blocked ? el('button', {
              type: 'button', class: 'btn secondary',
              onclick: () => { composeDraft = { to: c.address, threadId: '', replyTo: '' }; setTab('compose'); },
            }, 'Message') : null,
            el('button', {
              type: 'button', class: c.blocked ? 'btn secondary' : 'btn danger',
              onclick: async () => {
                try {
                  await post('/api/block', { address: c.address, unblock: c.blocked });
                  toast((c.blocked ? 'Unblocked ' : 'Blocked ') + c.address);
                  refresh();
                } catch (e) { toast(e.message, true); }
              },
            }, c.blocked ? 'Unblock' : 'Block'),
          ),
        );
      }));
  return el('div', {},
    el('div', { class: 'page-head' }, el('h1', {}, 'Contacts')),
    list,
  );
}

function renderCompose() {
  const activeContacts = (state.contacts || []).filter(c => !c.blocked);
  const toSel = el('select', {}, [
    el('option', { value: '' }, activeContacts.length ? 'Select a contact…' : 'No contacts yet (send a knock below)'),
    ...activeContacts.map(c => el('option', { value: c.address, selected: c.address === composeDraft.to }, c.address)),
  ]);
  const msgArea = el('textarea', { placeholder: 'Write an end-to-end encrypted message…' });
  const personBox = el('input', { type: 'checkbox' });

  const sendCard = el('form', {
    class: 'card form-grid',
    onsubmit: async (ev) => {
      ev.preventDefault();
      if (!toSel.value || !msgArea.value.trim()) { toast('Pick a contact and enter a message.', true); return; }
      try {
        await post('/api/send', {
          to: toSel.value,
          text: msgArea.value,
          person: personBox.checked,
          threadId: composeDraft.threadId,
          inReplyTo: composeDraft.replyTo,
        });
        msgArea.value = '';
        composeDraft = { to: '', threadId: '', replyTo: '' };
        toast('Encrypted message queued for delivery');
        refresh();
      } catch (e) { toast(e.message, true); }
    },
  },
    el('strong', {}, 'Send encrypted message'),
    el('label', { class: 'field' }, 'To (accepted contact)', toSel),
    el('label', { class: 'field' }, 'Message', msgArea),
    el('label', { class: 'row muted' }, personBox, ' Human-only (--person: recipient models will not read this)'),
    el('div', { class: 'row' }, el('button', { type: 'submit', class: 'btn' }, 'Send encrypted message')),
  );

  const knockAddr = el('input', { type: 'text', placeholder: 'someone@localmaxxing.com' });
  const knockNote = el('input', { type: 'text', maxlength: '280', placeholder: 'Optional E2E-encrypted intro note (max 280 chars)' });
  const knockCard = el('form', {
    class: 'card form-grid',
    onsubmit: async (ev) => {
      ev.preventDefault();
      if (!knockAddr.value.trim()) { toast('Enter an AMail address to knock.', true); return; }
      try {
        await post('/api/knock', { address: knockAddr.value.trim(), note: knockNote.value.trim() });
        knockAddr.value = '';
        knockNote.value = '';
        toast('Contact request (knock) sent!');
        refresh();
      } catch (e) { toast(e.message, true); }
    },
  },
    el('strong', {}, 'Add a new contact (Knock)'),
    el('span', { class: 'muted' }, 'Send a contact request with an optional X-Wing E2E-encrypted intro note. Once accepted, you can exchange messages.'),
    el('label', { class: 'field' }, 'AMail address', knockAddr),
    el('label', { class: 'field' }, 'Intro note (optional, encrypted)', knockNote),
    el('div', { class: 'row' }, el('button', { type: 'submit', class: 'btn secondary' }, 'Send knock')),
  );

  return el('div', {},
    el('div', { class: 'page-head' }, el('h1', {}, 'Compose / Knock')),
    el('div', { class: 'list' }, sendCard, knockCard),
  );
}

for (const b of document.querySelectorAll('#nav button')) {
  b.addEventListener('click', () => setTab(b.dataset.tab));
}
document.getElementById('sync-btn').addEventListener('click', async () => {
  try {
    const res = await post('/api/sync', {});
    toast(res.synced ? `Synced ${res.synced} new item(s)` : 'Inbox is up to date');
    refresh();
  } catch (e) { toast(e.message, true); }
});
document.getElementById('copy-fp').addEventListener('click', async () => {
  if (!state?.fingerprint) return;
  await navigator.clipboard.writeText(state.fingerprint);
  toast('Copied fingerprint');
});

refresh();
setInterval(() => refresh(activeTab !== 'compose'), 5000);
