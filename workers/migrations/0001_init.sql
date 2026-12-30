-- mailmaxxing/0.2 D1 schema (Times are Unix milliseconds UTC).

CREATE TABLE IF NOT EXISTS server_keys (
  kid         TEXT PRIMARY KEY,
  seed_b64url TEXT NOT NULL,
  public_key  TEXT NOT NULL,
  created_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS accounts (
  name            TEXT PRIMARY KEY,
  max_agents      INTEGER NOT NULL DEFAULT 10,
  sends_per_day   INTEGER NOT NULL DEFAULT 500,
  sends_per_month INTEGER NOT NULL DEFAULT 0,
  created_at      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tokens (
  hash         TEXT PRIMARY KEY,
  account      TEXT NOT NULL REFERENCES accounts(name) ON DELETE CASCADE,
  created_at   INTEGER NOT NULL,
  last_used_at INTEGER
);
CREATE INDEX IF NOT EXISTS tokens_account ON tokens(account);

-- Rows are never deleted: deleted agent names stay reserved (SPEC §7.1).
CREATE TABLE IF NOT EXISTS agents (
  name       TEXT PRIMARY KEY,
  account    TEXT NOT NULL,
  public_key TEXT NOT NULL,
  enc_key    TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  deleted_at INTEGER
);
CREATE INDEX IF NOT EXISTS agents_account ON agents(account);

CREATE TABLE IF NOT EXISTS contacts (
  agent      TEXT NOT NULL,
  address    TEXT NOT NULL,
  state      TEXT NOT NULL CHECK (state IN ('allowed', 'blocked')),
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (agent, address)
);

CREATE TABLE IF NOT EXISTS outstanding_knocks (
  agent       TEXT NOT NULL,
  recipient   TEXT NOT NULL,
  envelope_id TEXT NOT NULL,
  created_at  INTEGER NOT NULL,
  PRIMARY KEY (agent, recipient)
);

CREATE TABLE IF NOT EXISTS received_knocks (
  agent       TEXT NOT NULL,
  sender      TEXT NOT NULL,
  received_at INTEGER NOT NULL,
  PRIMARY KEY (agent, sender)
);

CREATE TABLE IF NOT EXISTS mailbox (
  seq         INTEGER PRIMARY KEY AUTOINCREMENT,
  id          TEXT NOT NULL UNIQUE,
  agent       TEXT NOT NULL,
  envelope_id TEXT NOT NULL,
  kind        TEXT NOT NULL,
  envelope    TEXT NOT NULL,
  signature   TEXT NOT NULL,
  sender      TEXT NOT NULL,
  sender_key  TEXT NOT NULL,
  received_at INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS mailbox_agent ON mailbox(agent, seq);
CREATE INDEX IF NOT EXISTS mailbox_sender ON mailbox(agent, sender);
CREATE INDEX IF NOT EXISTS mailbox_expires ON mailbox(expires_at);

CREATE TABLE IF NOT EXISTS outbox (
  agent           TEXT NOT NULL,
  id              TEXT NOT NULL,
  recipient       TEXT NOT NULL,
  kind            TEXT NOT NULL,
  envelope        TEXT NOT NULL,
  signature       TEXT NOT NULL,
  status          TEXT NOT NULL CHECK (status IN ('queued', 'delivered', 'failed')),
  attempts        INTEGER NOT NULL DEFAULT 0,
  next_attempt_at INTEGER NOT NULL,
  last_error      TEXT NOT NULL DEFAULT '',
  updated_at      INTEGER NOT NULL,
  expires_at      INTEGER NOT NULL,
  PRIMARY KEY (agent, id)
);
CREATE INDEX IF NOT EXISTS outbox_due ON outbox(status, next_attempt_at);
CREATE INDEX IF NOT EXISTS outbox_expires ON outbox(expires_at);

CREATE TABLE IF NOT EXISTS seen_ids (
  sender     TEXT NOT NULL,
  id         TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (sender, id)
);
CREATE INDEX IF NOT EXISTS seen_ids_expires ON seen_ids(expires_at);

CREATE TABLE IF NOT EXISTS send_log (
  account TEXT NOT NULL,
  sent_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS send_log_account ON send_log(account, sent_at);

CREATE TABLE IF NOT EXISTS blocked_domains (
  domain     TEXT PRIMARY KEY,
  reason     TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
