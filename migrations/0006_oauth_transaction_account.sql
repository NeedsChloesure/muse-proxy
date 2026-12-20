PRAGMA foreign_keys = ON;

-- Bind a pending authorization transaction to the account that loaded it.
-- NULL until a signed-in account (or a successful login) claims it; approval
-- then requires the session account to match.
ALTER TABLE oauth_transactions ADD COLUMN account_id TEXT REFERENCES accounts(id) ON DELETE CASCADE;
CREATE INDEX idx_oauth_transactions_account ON oauth_transactions(account_id);
