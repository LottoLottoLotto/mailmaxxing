-- Limits the operator locked: the admin API's account PUT leaves them unchanged.
ALTER TABLE accounts ADD COLUMN limits_locked INTEGER NOT NULL DEFAULT 0;

-- The agent creation budget counts an account's creations, deleted agents included.
CREATE INDEX agents_account_created ON agents(account, created_at);

-- Old received knocks are purged by age.
CREATE INDEX received_knocks_received ON received_knocks(received_at);
