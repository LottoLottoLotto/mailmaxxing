-- Optional public X-Wing encryption key published in the directory so senders can
-- end-to-end encrypt a short intro note on a knock (TOFU).
ALTER TABLE agents ADD COLUMN enc_key TEXT NOT NULL DEFAULT '';
