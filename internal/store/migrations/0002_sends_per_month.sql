-- Monthly send allowance per account, counted per calendar month in UTC. 0 means no monthly limit.
ALTER TABLE accounts ADD COLUMN sends_per_month INTEGER NOT NULL DEFAULT 0;
