PRAGMA foreign_keys = ON;

-- OAuth 2.1 authorization server for MCP --------------------------------
--
-- MCP clients that cannot be handed a muse_ API key log in through OAuth.
-- An OAuth grant never invents permissions: the user chooses one of their
-- existing API keys at consent time, and issued access tokens resolve to that
-- key. Deleting the key (or the account) therefore revokes every token
-- immediately through the foreign-key cascades below.

CREATE TABLE oauth_clients (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	redirect_uris_json TEXT NOT NULL,
	token_endpoint_auth_method TEXT NOT NULL, -- client_secret_basic | client_secret_post | none
	client_secret_hash TEXT, -- NULL for public clients
	created_at INTEGER NOT NULL
);

CREATE TABLE oauth_codes (
	code_hash TEXT PRIMARY KEY,
	client_id TEXT NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
	account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
	key_id TEXT NOT NULL REFERENCES api_keys(id) ON DELETE CASCADE,
	redirect_uri TEXT NOT NULL,
	code_challenge TEXT NOT NULL,
	resource TEXT NOT NULL,
	scope TEXT NOT NULL,
	expires_at INTEGER NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE INDEX idx_oauth_codes_client ON oauth_codes(client_id);

CREATE TABLE oauth_tokens (
	token_hash TEXT PRIMARY KEY,
	token_type TEXT NOT NULL CHECK (token_type IN ('access', 'refresh')),
	client_id TEXT NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
	account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
	key_id TEXT NOT NULL REFERENCES api_keys(id) ON DELETE CASCADE,
	resource TEXT NOT NULL,
	scope TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL
);
CREATE INDEX idx_oauth_tokens_key ON oauth_tokens(key_id);
CREATE INDEX idx_oauth_tokens_client ON oauth_tokens(client_id);
CREATE INDEX idx_oauth_tokens_expiry ON oauth_tokens(expires_at);
