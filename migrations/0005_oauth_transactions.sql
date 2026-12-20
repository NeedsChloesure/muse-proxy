PRAGMA foreign_keys = ON;

-- Server-side authorization transactions -------------------------------------
--
-- Each GET /oauth/authorize creates one short-lived transaction and a matching
-- HttpOnly browser cookie. A POST /oauth/authorize must present both the
-- transaction token and that cookie, which stops cross-site forms and login
-- CSRF from submitting a login or consent approval. The row records the exact
-- validated parameters so a tampered hidden field cannot change the request.

CREATE TABLE oauth_transactions (
	id_hash TEXT PRIMARY KEY,
	client_id TEXT NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
	redirect_uri TEXT NOT NULL,
	state TEXT,
	code_challenge TEXT NOT NULL,
	resource TEXT NOT NULL,
	scope TEXT NOT NULL,
	expires_at INTEGER NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE INDEX idx_oauth_transactions_expiry ON oauth_transactions(expires_at);
