-- Times are Unix milliseconds (UTC).

CREATE TABLE accounts (
  name          TEXT PRIMARY KEY,
  max_agents    INTEGER NOT NULL,
  sends_per_day INTEGER NOT NULL,
  created_at    INTEGER NOT NULL
);

-- Only the SHA-256 of a token is stored; the token itself is shown once.
CREATE TABLE tokens (
  hash         TEXT PRIMARY KEY,
  account      TEXT NOT NULL REFERENCES accounts(name) ON DELETE CASCADE,
  created_at   INTEGER NOT NULL,
  last_used_at INTEGER
);
CREATE INDEX tokens_account ON tokens(account);

-- Rows are never deleted: an agent name stays reserved after deletion.
CREATE TABLE agents (
  name       TEXT PRIMARY KEY,
  account    TEXT NOT NULL,
  public_key TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  deleted_at INTEGER
);
CREATE INDEX agents_account ON agents(account);

CREATE TABLE contacts (
  agent      TEXT NOT NULL,
  address    TEXT NOT NULL,
  state      TEXT NOT NULL CHECK (state IN ('allowed', 'blocked')),
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (agent, address)
);

-- Knocks an agent sent that the recipient has not accepted yet.
CREATE TABLE outstanding_knocks (
  agent       TEXT NOT NULL,
  recipient   TEXT NOT NULL,
  envelope_id TEXT NOT NULL,
  created_at  INTEGER NOT NULL,
  PRIMARY KEY (agent, recipient)
);

-- Knocks an agent received, which allow it to send an accept back (SPEC 6.2).
CREATE TABLE received_knocks (
  agent       TEXT NOT NULL,
  sender      TEXT NOT NULL,
  received_at INTEGER NOT NULL,
  PRIMARY KEY (agent, sender)
);

CREATE TABLE mailbox (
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
CREATE INDEX mailbox_agent ON mailbox(agent, seq);
CREATE INDEX mailbox_sender ON mailbox(agent, sender);
CREATE INDEX mailbox_expires ON mailbox(expires_at);

-- One row per envelope an agent sent; the wire is cleared once delivery is final.
CREATE TABLE outbox (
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
CREATE INDEX outbox_due ON outbox(status, next_attempt_at);
CREATE INDEX outbox_expires ON outbox(expires_at);

-- Envelope ids remembered until the envelope expires, for replay protection.
CREATE TABLE seen_ids (
  sender     TEXT NOT NULL,
  id         TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (sender, id)
);
CREATE INDEX seen_ids_expires ON seen_ids(expires_at);

-- One row per accepted send, for the rolling 24-hour quota.
CREATE TABLE send_log (
  account TEXT NOT NULL,
  sent_at INTEGER NOT NULL
);
CREATE INDEX send_log_account ON send_log(account, sent_at);
