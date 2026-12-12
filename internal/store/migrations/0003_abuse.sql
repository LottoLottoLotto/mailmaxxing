-- A suspended account keeps its agents and still receives mail, but its tokens are refused.
ALTER TABLE accounts ADD COLUMN suspended INTEGER NOT NULL DEFAULT 0;
ALTER TABLE accounts ADD COLUMN suspended_reason TEXT NOT NULL DEFAULT '';

-- Domains this server refuses to exchange mail with; an entry also covers its subdomains.
CREATE TABLE blocked_domains (
  domain     TEXT PRIMARY KEY,
  reason     TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

-- Top-sender reports group the send log by time alone.
CREATE INDEX send_log_sent_at ON send_log(sent_at);
