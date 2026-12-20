/**
 * D1 query helpers.
 *
 * Rows are mapped from snake_case to the camelCase domain types in src/types.ts
 * so snake_case never leaks past this module.
 */

import type {
	Access,
	Account,
	ApiKey,
	ApiKeyGrant,
	Connection,
	ConnectionResource,
	NoticeSeverity,
	OAuthClient,
	OAuthCode,
	OAuthToken,
	OAuthTransaction,
	Session,
} from '../types';

type Param = string | number | null;

async function first<T>(db: D1Database, sql: string, params: Param[] = []): Promise<T | null> {
	const statement = db.prepare(sql);
	const bound = params.length > 0 ? statement.bind(...params) : statement;
	return (await bound.first<T>()) ?? null;
}

async function all<T>(db: D1Database, sql: string, params: Param[] = []): Promise<T[]> {
	const statement = db.prepare(sql);
	const bound = params.length > 0 ? statement.bind(...params) : statement;
	const result = await bound.all<T>();
	return result.results ?? [];
}

async function run(db: D1Database, sql: string, params: Param[] = []): Promise<number> {
	const statement = db.prepare(sql);
	const bound = params.length > 0 ? statement.bind(...params) : statement;
	const result = await bound.run();
	return result.meta.changes ?? 0;
}

// -- accounts ----------------------------------------------------------------

interface RawAccount {
	id: string;
	username: string;
	password_hash: string;
	is_admin: number;
	created_at: number;
	disabled_at: number | null;
	failed_logins: number;
	locked_until: number | null;
}

function mapAccount(row: RawAccount): Account {
	return {
		id: row.id,
		username: row.username,
		passwordHash: row.password_hash,
		isAdmin: row.is_admin === 1,
		createdAt: row.created_at,
		disabledAt: row.disabled_at,
		failedLogins: row.failed_logins ?? 0,
		lockedUntil: row.locked_until ?? null,
	};
}

type JoinedAccount = { account_row_id: string | null } & {
	[K in Exclude<keyof RawAccount, 'id'> as `account_${K}`]: RawAccount[K];
};

const joinedAccountColumns = `a.id AS account_row_id, a.username AS account_username,
	a.password_hash AS account_password_hash, a.is_admin AS account_is_admin,
	a.created_at AS account_created_at, a.disabled_at AS account_disabled_at,
	a.failed_logins AS account_failed_logins, a.locked_until AS account_locked_until`;

function mapJoinedAccount(row: JoinedAccount): Account | null {
	if (row.account_row_id === null) return null;
	return mapAccount({
		id: row.account_row_id,
		username: row.account_username,
		password_hash: row.account_password_hash,
		is_admin: row.account_is_admin,
		created_at: row.account_created_at,
		disabled_at: row.account_disabled_at,
		failed_logins: row.account_failed_logins,
		locked_until: row.account_locked_until,
	});
}

export async function hasAccounts(db: D1Database): Promise<boolean> {
	const row = await first<{ present: number }>(db, 'SELECT EXISTS(SELECT 1 FROM accounts) AS present');
	return row?.present === 1;
}

export async function getAccountById(db: D1Database, id: string): Promise<Account | null> {
	const row = await first<RawAccount>(db, 'SELECT * FROM accounts WHERE id = ?', [id]);
	return row ? mapAccount(row) : null;
}

export async function getAccountByUsername(db: D1Database, username: string): Promise<Account | null> {
	const row = await first<RawAccount>(db, 'SELECT * FROM accounts WHERE username = ? COLLATE NOCASE', [username]);
	return row ? mapAccount(row) : null;
}

export async function listAccounts(db: D1Database): Promise<Account[]> {
	const rows = await all<RawAccount>(db, 'SELECT * FROM accounts ORDER BY created_at ASC');
	return rows.map(mapAccount);
}

export async function listAccountsWithConnectionCounts(db: D1Database): Promise<Array<Account & { connectionCount: number }>> {
	const rows = await all<RawAccount & { connection_count: number }>(
		db,
		`SELECT a.*, (SELECT COUNT(*) FROM connections c WHERE c.account_id = a.id) AS connection_count
		 FROM accounts a ORDER BY a.created_at ASC`,
	);
	return rows.map((row) => ({ ...mapAccount(row), connectionCount: row.connection_count }));
}

export async function createAccount(
	db: D1Database,
	input: { id: string; username: string; passwordHash: string; isAdmin: boolean; createdAt: number },
): Promise<void> {
	await run(db, 'INSERT INTO accounts (id, username, password_hash, is_admin, created_at, disabled_at) VALUES (?, ?, ?, ?, ?, NULL)', [
		input.id,
		input.username,
		input.passwordHash,
		input.isAdmin ? 1 : 0,
		input.createdAt,
	]);
}

export async function createFirstAccount(
	db: D1Database,
	input: { id: string; username: string; passwordHash: string; createdAt: number },
): Promise<boolean> {
	const result = await db
		.prepare(
			`INSERT INTO accounts (id, username, password_hash, is_admin, created_at, disabled_at)
			 SELECT ?, ?, ?, 1, ?, NULL
			 WHERE NOT EXISTS (SELECT 1 FROM accounts)`,
		)
		.bind(input.id, input.username, input.passwordHash, input.createdAt)
		.run();
	return result.meta.changes === 1;
}
export async function setAccountPassword(db: D1Database, id: string, passwordHash: string): Promise<void> {
	await run(db, 'UPDATE accounts SET password_hash = ? WHERE id = ?', [passwordHash, id]);
}

/** Record a failed sign-in, locking the account once the threshold is hit. */
export async function registerFailedLogin(
	db: D1Database,
	account: Account,
	now: number,
	threshold: number,
	lockMs: number,
): Promise<void> {
	const attempts = account.failedLogins + 1;
	const lockedUntil = attempts >= threshold ? now + lockMs : account.lockedUntil;
	await run(db, 'UPDATE accounts SET failed_logins = ?, locked_until = ? WHERE id = ?', [attempts, lockedUntil, account.id]);
}

export async function clearFailedLogins(db: D1Database, id: string): Promise<void> {
	await run(db, 'UPDATE accounts SET failed_logins = 0, locked_until = NULL WHERE id = ?', [id]);
}

export async function updateAccountFlags(
	db: D1Database,
	id: string,
	changes: { isAdmin?: boolean; disabledAt?: number | null },
): Promise<void> {
	if (changes.isAdmin !== undefined) {
		await run(db, 'UPDATE accounts SET is_admin = ? WHERE id = ?', [changes.isAdmin ? 1 : 0, id]);
	}
	if (changes.disabledAt !== undefined) {
		await run(db, 'UPDATE accounts SET disabled_at = ? WHERE id = ?', [changes.disabledAt, id]);
	}
}

// -- sessions ----------------------------------------------------------------

interface RawSession {
	id: string;
	token_hash: string;
	account_id: string;
	created_at: number;
	expires_at: number;
	user_agent: string | null;
}

function mapSession(row: RawSession): Session {
	return {
		id: row.id,
		tokenHash: row.token_hash,
		accountId: row.account_id,
		createdAt: row.created_at,
		expiresAt: row.expires_at,
		userAgent: row.user_agent,
	};
}

export async function createSession(
	db: D1Database,
	input: { id: string; tokenHash: string; accountId: string; createdAt: number; expiresAt: number; userAgent: string | null },
): Promise<void> {
	await run(
		db,
		'INSERT INTO sessions (id, token_hash, account_id, created_at, expires_at, user_agent) VALUES (?, ?, ?, ?, ?, ?)',
		[input.id, input.tokenHash, input.accountId, input.createdAt, input.expiresAt, input.userAgent],
	);
}

export async function getSessionIdentityByTokenHash(
	db: D1Database,
	tokenHash: string,
): Promise<{ session: Session; account: Account | null } | null> {
	const row = await first<RawSession & JoinedAccount>(
		db,
		`SELECT s.*, ${joinedAccountColumns} FROM sessions s
		 LEFT JOIN accounts a ON a.id = s.account_id WHERE s.token_hash = ?`,
		[tokenHash],
	);
	return row ? { session: mapSession(row), account: mapJoinedAccount(row) } : null;
}

export async function deleteSessionByTokenHash(db: D1Database, tokenHash: string): Promise<void> {
	await run(db, 'DELETE FROM sessions WHERE token_hash = ?', [tokenHash]);
}

export async function deleteAccountSessions(db: D1Database, accountId: string): Promise<void> {
	await run(db, 'DELETE FROM sessions WHERE account_id = ?', [accountId]);
}

export async function purgeExpiredSessions(db: D1Database, now: number): Promise<void> {
	await run(db, 'DELETE FROM sessions WHERE expires_at <= ?', [now]);
}

// -- connections -------------------------------------------------------------

interface RawConnection {
	id: string;
	account_id: string;
	provider: string;
	label: string;
	auth_type: string;
	username: string | null;
	secret_ciphertext: string;
	secret_hint: string;
	config_json: string;
	status: string;
	last_error: string | null;
	created_at: number;
	updated_at: number;
}

function mapConnection(row: RawConnection): Connection {
	return {
		id: row.id,
		accountId: row.account_id,
		provider: row.provider,
		label: row.label,
		authType: row.auth_type,
		username: row.username,
		secretCiphertext: row.secret_ciphertext,
		secretHint: row.secret_hint,
		configJson: row.config_json,
		status: row.status,
		lastError: row.last_error,
		createdAt: row.created_at,
		updatedAt: row.updated_at,
	};
}

export async function createConnection(
	db: D1Database,
	input: {
		id: string;
		accountId: string;
		provider: string;
		label: string;
		authType: string;
		username: string | null;
		secretCiphertext: string;
		secretHint: string;
		configJson: string;
		now: number;
	},
): Promise<void> {
	await run(
		db,
		`INSERT INTO connections (id, account_id, provider, label, auth_type, username, secret_ciphertext, secret_hint, config_json, status, last_error, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'unverified', NULL, ?, ?)`,
		[
			input.id,
			input.accountId,
			input.provider,
			input.label,
			input.authType,
			input.username,
			input.secretCiphertext,
			input.secretHint,
			input.configJson,
			input.now,
			input.now,
		],
	);
}

export async function listConnections(db: D1Database, accountId: string): Promise<Connection[]> {
	const rows = await all<RawConnection>(db, 'SELECT * FROM connections WHERE account_id = ? ORDER BY created_at ASC', [accountId]);
	return rows.map(mapConnection);
}

export async function listConnectionsByIds(db: D1Database, accountId: string, connectionIds: string[]): Promise<Connection[]> {
	const rows: Array<RawConnection & { row_order: number }> = [];
	const uniqueIds = [...new Set(connectionIds)];
	for (let offset = 0; offset < uniqueIds.length; offset += 4) {
		const ids = uniqueIds.slice(offset, offset + 4);
		const sql = ids.map(() => 'SELECT *, rowid AS row_order FROM connections WHERE id = ? AND account_id = ?').join(' UNION ALL ');
		rows.push(...await all<RawConnection & { row_order: number }>(db, sql, ids.flatMap((id) => [id, accountId])));
	}
	rows.sort((a, b) => a.created_at - b.created_at || a.row_order - b.row_order);
	return rows.map(mapConnection);
}

export async function getConnection(db: D1Database, id: string): Promise<Connection | null> {
	const row = await first<RawConnection>(db, 'SELECT * FROM connections WHERE id = ?', [id]);
	return row ? mapConnection(row) : null;
}

export async function getConnectionForAccount(db: D1Database, id: string, accountId: string): Promise<Connection | null> {
	const row = await first<RawConnection>(db, 'SELECT * FROM connections WHERE id = ? AND account_id = ?', [id, accountId]);
	return row ? mapConnection(row) : null;
}

/** The account's singleton connection for a local service such as mail. */
export async function getConnectionByProvider(
	db: D1Database,
	accountId: string,
	provider: string,
): Promise<Connection | null> {
	const row = await first<RawConnection>(
		db,
		'SELECT * FROM connections WHERE account_id = ? AND provider = ? ORDER BY created_at ASC LIMIT 1',
		[accountId, provider],
	);
	return row ? mapConnection(row) : null;
}

export async function updateConnection(
	db: D1Database,
	id: string,
	changes: {
		label?: string;
		username?: string | null;
		secretCiphertext?: string;
		secretHint?: string;
		configJson?: string;
		status?: string;
		lastError?: string | null;
		authType?: string;
	},
	now: number,
): Promise<void> {
	const sets: string[] = [];
	const params: Param[] = [];
	if (changes.label !== undefined) {
		sets.push('label = ?');
		params.push(changes.label);
	}
	if (changes.configJson !== undefined) {
		sets.push('config_json = ?');
		params.push(changes.configJson);
	}
	if (changes.username !== undefined) {
		sets.push('username = ?');
		params.push(changes.username);
	}
	if (changes.secretCiphertext !== undefined) {
		sets.push('secret_ciphertext = ?');
		params.push(changes.secretCiphertext);
	}
	if (changes.secretHint !== undefined) {
		sets.push('secret_hint = ?');
		params.push(changes.secretHint);
	}
	if (changes.authType !== undefined) {
		sets.push('auth_type = ?');
		params.push(changes.authType);
	}
	if (changes.status !== undefined) {
		sets.push('status = ?');
		params.push(changes.status);
	}
	if (changes.lastError !== undefined) {
		sets.push('last_error = ?');
		params.push(changes.lastError);
	}
	if (sets.length === 0) return;
	sets.push('updated_at = ?');
	params.push(now);
	params.push(id);
	await run(db, `UPDATE connections SET ${sets.join(', ')} WHERE id = ?`, params);
}

export async function deleteConnection(db: D1Database, id: string): Promise<void> {
	await run(db, 'DELETE FROM connections WHERE id = ?', [id]);
}

// -- connection resources ----------------------------------------------------

interface RawResource {
	id: string;
	connection_id: string;
	resource_key: string;
	kind: string;
	display_name: string | null;
	max_access: string;
	meta_json: string;
	discovered_at: number;
}

function mapResource(row: RawResource): ConnectionResource {
	return {
		id: row.id,
		connectionId: row.connection_id,
		resourceKey: row.resource_key,
		kind: row.kind,
		displayName: row.display_name,
		maxAccess: row.max_access as Access,
		metaJson: row.meta_json,
		discoveredAt: row.discovered_at,
	};
}

/** Insert or refresh a resource. `max_access` is only set on first insert. */
export async function upsertResource(
	db: D1Database,
	input: {
		id: string;
		connectionId: string;
		resourceKey: string;
		kind: string;
		displayName: string | null;
		metaJson: string;
		now: number;
	},
): Promise<void> {
	await run(
		db,
		`INSERT INTO connection_resources (id, connection_id, resource_key, kind, display_name, max_access, meta_json, discovered_at)
		 VALUES (?, ?, ?, ?, ?, 'none', ?, ?)
		 ON CONFLICT (connection_id, resource_key) DO UPDATE SET
		   kind = excluded.kind,
		   display_name = excluded.display_name,
		   meta_json = excluded.meta_json,
		   discovered_at = excluded.discovered_at`,
		[input.id, input.connectionId, input.resourceKey, input.kind, input.displayName, input.metaJson, input.now],
	);
}

export async function listResources(db: D1Database, connectionId: string): Promise<ConnectionResource[]> {
	const rows = await all<RawResource>(db, 'SELECT * FROM connection_resources WHERE connection_id = ? ORDER BY resource_key ASC', [
		connectionId,
	]);
	return rows.map(mapResource);
}

export async function listResourcesForConnections(db: D1Database, connectionIds: string[]): Promise<ConnectionResource[]> {
	const rows: RawResource[] = [];
	const uniqueIds = [...new Set(connectionIds)];
	// D1 limits compound SELECTs to four terms. Individual indexed lookups also
	// avoid the extra rows read by multi-id IN queries on D1.
	for (let offset = 0; offset < uniqueIds.length; offset += 4) {
		const ids = uniqueIds.slice(offset, offset + 4);
		const sql = ids.map(() =>
			'SELECT * FROM (SELECT * FROM connection_resources WHERE connection_id = ? ORDER BY resource_key ASC)',
		).join(' UNION ALL ');
		rows.push(...await all<RawResource>(db, sql, ids));
	}
	return rows.map(mapResource);
}

export async function getResource(db: D1Database, id: string): Promise<ConnectionResource | null> {
	const row = await first<RawResource>(db, 'SELECT * FROM connection_resources WHERE id = ?', [id]);
	return row ? mapResource(row) : null;
}

export async function getResourceByKey(db: D1Database, connectionId: string, resourceKey: string): Promise<ConnectionResource | null> {
	const row = await first<RawResource>(db, 'SELECT * FROM connection_resources WHERE connection_id = ? AND resource_key = ?', [
		connectionId,
		resourceKey,
	]);
	return row ? mapResource(row) : null;
}

export async function setResourceAccess(db: D1Database, id: string, access: Access): Promise<void> {
	await run(db, 'UPDATE connection_resources SET max_access = ? WHERE id = ?', [access, id]);
}

export async function deleteResources(db: D1Database, ids: string[]): Promise<void> {
	if (ids.length === 0) return;
	const placeholders = ids.map(() => '?').join(', ');
	await run(db, `DELETE FROM connection_resources WHERE id IN (${placeholders})`, ids);
}

// -- api keys ----------------------------------------------------------------

interface RawApiKey {
	id: string;
	account_id: string;
	name: string;
	prefix: string;
	token_hash: string;
	created_at: number;
	expires_at: number | null;
	last_used_at: number | null;
}

function mapApiKey(row: RawApiKey): ApiKey {
	return {
		id: row.id,
		accountId: row.account_id,
		name: row.name,
		prefix: row.prefix,
		tokenHash: row.token_hash,
		createdAt: row.created_at,
		expiresAt: row.expires_at,
		lastUsedAt: row.last_used_at,
	};
}

export async function createApiKey(
	db: D1Database,
	input: { id: string; accountId: string; name: string; prefix: string; tokenHash: string; createdAt: number; expiresAt: number | null },
): Promise<void> {
	await run(
		db,
		'INSERT INTO api_keys (id, account_id, name, prefix, token_hash, created_at, expires_at, last_used_at) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)',
		[input.id, input.accountId, input.name, input.prefix, input.tokenHash, input.createdAt, input.expiresAt],
	);
}

export async function listApiKeys(db: D1Database, accountId: string): Promise<ApiKey[]> {
	const rows = await all<RawApiKey>(db, 'SELECT * FROM api_keys WHERE account_id = ? ORDER BY created_at DESC', [accountId]);
	return rows.map(mapApiKey);
}

export async function getApiKey(db: D1Database, id: string): Promise<ApiKey | null> {
	const row = await first<RawApiKey>(db, 'SELECT * FROM api_keys WHERE id = ?', [id]);
	return row ? mapApiKey(row) : null;
}

export async function getApiKeyByTokenHash(db: D1Database, tokenHash: string): Promise<ApiKey | null> {
	const row = await first<RawApiKey>(db, 'SELECT * FROM api_keys WHERE token_hash = ?', [tokenHash]);
	return row ? mapApiKey(row) : null;
}

export async function getApiKeyIdentityByTokenHash(
	db: D1Database,
	tokenHash: string,
): Promise<{ key: ApiKey; account: Account | null } | null> {
	const row = await first<RawApiKey & JoinedAccount>(
		db,
		`SELECT k.*, ${joinedAccountColumns} FROM api_keys k
		 LEFT JOIN accounts a ON a.id = k.account_id WHERE k.token_hash = ?`,
		[tokenHash],
	);
	return row ? { key: mapApiKey(row), account: mapJoinedAccount(row) } : null;
}

/** Keys that can still authenticate: revocation deletes, so only expiry can kill one in place. */
export async function listActiveKeyIdsForNotice(
	db: D1Database,
	accountId: string,
	target: { kind: 'account' } | { kind: 'key'; keyId: string } | { kind: 'connection'; connectionId: string; resourceKey?: string | null },
): Promise<string[]> {
	const now = Date.now();
	let sql = 'SELECT k.id FROM api_keys k WHERE k.account_id = ? AND (k.expires_at IS NULL OR k.expires_at > ?)';
	const params: Param[] = [accountId, now];
	if (target.kind === 'key') {
		sql += ' AND k.id = ?';
		params.push(target.keyId);
	} else if (target.kind === 'connection') {
		sql += ' AND EXISTS (SELECT 1 FROM api_key_grants g WHERE g.key_id = k.id AND g.connection_id = ?';
		params.push(target.connectionId);
		if (target.resourceKey !== null && target.resourceKey !== undefined) {
			sql += " AND (g.resource_key = ? OR g.resource_key = '*')";
			params.push(target.resourceKey);
		}
		sql += ')';
	}
	const rows = await all<{ id: string }>(db, sql, params);
	return rows.map((row) => row.id);
}

export async function updateApiKey(
	db: D1Database,
	id: string,
	changes: { name?: string; expiresAt?: number | null },
): Promise<void> {
	if (changes.name !== undefined) await run(db, 'UPDATE api_keys SET name = ? WHERE id = ?', [changes.name, id]);
	if (changes.expiresAt !== undefined) await run(db, 'UPDATE api_keys SET expires_at = ? WHERE id = ?', [changes.expiresAt, id]);
}

/** Expunge a key outright; grants and unread notices cascade with it. */
export async function deleteApiKey(db: D1Database, id: string): Promise<void> {
	await run(db, 'DELETE FROM api_keys WHERE id = ?', [id]);
}

export async function touchApiKey(db: D1Database, id: string): Promise<void> {
	const now = Date.now()
	const oneDayAgo = now - 86_400_000
	await run(db, 'UPDATE api_keys SET last_used_at = ? WHERE id = ? AND (last_used_at IS NULL OR last_used_at <= ?)', [now, id, oneDayAgo]);
}

// -- grants ------------------------------------------------------------------

interface RawGrant {
	id: string;
	key_id: string;
	connection_id: string;
	resource_key: string;
	max_access: string;
}

function mapGrant(row: RawGrant): ApiKeyGrant {
	return {
		id: row.id,
		keyId: row.key_id,
		connectionId: row.connection_id,
		resourceKey: row.resource_key,
		maxAccess: row.max_access as Exclude<Access, 'none'>,
	};
}

/** Replace a key's entire grant set. */
export async function replaceGrants(
	db: D1Database,
	keyId: string,
	grants: Array<{ id: string; connectionId: string; resourceKey: string; maxAccess: Exclude<Access, 'none'> }>,
): Promise<void> {
	const statements = [
		db.prepare('DELETE FROM api_key_grants WHERE key_id = ?').bind(keyId),
		...grants.map((grant) =>
			db
				.prepare('INSERT INTO api_key_grants (id, key_id, connection_id, resource_key, max_access) VALUES (?, ?, ?, ?, ?)')
				.bind(grant.id, keyId, grant.connectionId, grant.resourceKey, grant.maxAccess),
		),
	];
	await db.batch(statements);
}

export async function listGrantsForKey(db: D1Database, keyId: string): Promise<ApiKeyGrant[]> {
	const rows = await all<RawGrant>(db, 'SELECT * FROM api_key_grants WHERE key_id = ?', [keyId]);
	return rows.map(mapGrant);
}

export async function listGrantsForKeyConnection(db: D1Database, keyId: string, connectionId: string): Promise<ApiKeyGrant[]> {
	const rows = await all<RawGrant>(db, 'SELECT * FROM api_key_grants WHERE key_id = ? AND connection_id = ?', [keyId, connectionId]);
	return rows.map(mapGrant);
}

export async function listGrantsForKeys(db: D1Database, keyIds: string[]): Promise<ApiKeyGrant[]> {
	const rows: RawGrant[] = [];
	const uniqueIds = [...new Set(keyIds)];
	for (let offset = 0; offset < uniqueIds.length; offset += 4) {
		const ids = uniqueIds.slice(offset, offset + 4);
		const sql = ids.map(() => 'SELECT * FROM api_key_grants WHERE key_id = ?').join(' UNION ALL ');
		rows.push(...await all<RawGrant>(db, sql, ids));
	}
	return rows.map(mapGrant);
}

// -- agent notices -----------------------------------------------------------
//
// One row per (notice, key); the content is carried directly on the row. There
// is no account-wide master copy: notices exist for the agents, and the human's
// surfaces (dashboard, key list) state what is true now rather than what changed.
// Acknowledging deletes, so storage is bounded by what agents have not read.

export interface AgentNotice {
	id: string;
	keyId: string;
	kind: string;
	severity: NoticeSeverity;
	title: string;
	body: string;
	connectionId: string | null;
	resourceKey: string | null;
	metaJson: string;
	createdAt: number;
}

interface RawAgentNotice {
	id: string;
	key_id: string;
	kind: string;
	severity: string;
	title: string;
	body: string;
	connection_id: string | null;
	resource_key: string | null;
	meta_json: string;
	created_at: number;
}

function mapAgentNotice(row: RawAgentNotice): AgentNotice {
	return {
		id: row.id,
		keyId: row.key_id,
		kind: row.kind,
		severity: row.severity as NoticeSeverity,
		title: row.title,
		body: row.body,
		connectionId: row.connection_id,
		resourceKey: row.resource_key,
		metaJson: row.meta_json,
		createdAt: row.created_at,
	};
}

export async function createAgentNotice(
	db: D1Database,
	input: {
		id: string;
		keyId: string;
		kind: string;
		severity: NoticeSeverity;
		title: string;
		body: string;
		connectionId: string | null;
		resourceKey: string | null;
		metaJson: string;
		now: number;
	},
): Promise<void> {
	await run(
		db,
		`INSERT INTO agent_notices (id, key_id, kind, severity, title, body, connection_id, resource_key, meta_json, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		[
			input.id,
			input.keyId,
			input.kind,
			input.severity,
			input.title,
			input.body,
			input.connectionId,
			input.resourceKey,
			input.metaJson,
			input.now,
		],
	);
}

export async function listPendingAgentNotices(db: D1Database, keyId: string, limit = 50): Promise<AgentNotice[]> {
	const rows = await all<RawAgentNotice>(
		db,
		'SELECT * FROM agent_notices WHERE key_id = ? ORDER BY created_at ASC LIMIT ?',
		[keyId, limit],
	);
	return rows.map(mapAgentNotice);
}

export async function countPendingNoticesForKey(db: D1Database, keyId: string): Promise<number> {
	const row = await first<{ count: number }>(db, 'SELECT COUNT(*) AS count FROM agent_notices WHERE key_id = ?', [keyId]);
	return row?.count ?? 0;
}

/** Acknowledging is deletion: the notice is gone for this key once read. */
export async function deleteAgentNotices(db: D1Database, keyId: string, ids: string[]): Promise<void> {
	if (ids.length === 0) return;
	const placeholders = ids.map(() => '?').join(', ');
	await run(db, `DELETE FROM agent_notices WHERE key_id = ? AND id IN (${placeholders})`, [keyId, ...ids]);
}

// -- oauth ------------------------------------------------------------------

interface RawOAuthClient {
	id: string;
	name: string;
	redirect_uris_json: string;
	token_endpoint_auth_method: string;
	client_secret_hash: string | null;
	created_at: number;
}

function mapOAuthClient(row: RawOAuthClient): OAuthClient {
	let redirectUris: string[] = [];
	try {
		const parsed = JSON.parse(row.redirect_uris_json) as unknown;
		if (Array.isArray(parsed) && parsed.every((uri) => typeof uri === 'string')) redirectUris = parsed;
	} catch {
		redirectUris = [];
	}
	return {
		id: row.id,
		name: row.name,
		redirectUris,
		tokenEndpointAuthMethod: row.token_endpoint_auth_method,
		clientSecretHash: row.client_secret_hash,
		createdAt: row.created_at,
	};
}

export async function createOAuthClient(
	db: D1Database,
	input: {
		id: string;
		name: string;
		redirectUris: string[];
		tokenEndpointAuthMethod: string;
		clientSecretHash: string | null;
		createdAt: number;
	},
): Promise<void> {
	await run(
		db,
		'INSERT INTO oauth_clients (id, name, redirect_uris_json, token_endpoint_auth_method, client_secret_hash, created_at) VALUES (?, ?, ?, ?, ?, ?)',
		[
			input.id,
			input.name,
			JSON.stringify(input.redirectUris),
			input.tokenEndpointAuthMethod,
			input.clientSecretHash,
			input.createdAt,
		],
	);
}

export async function getOAuthClient(db: D1Database, id: string): Promise<OAuthClient | null> {
	const row = await first<RawOAuthClient>(db, 'SELECT * FROM oauth_clients WHERE id = ?', [id]);
	return row ? mapOAuthClient(row) : null;
}

interface RawOAuthTransaction {
	id_hash: string;
	client_id: string;
	account_id: string | null;
	redirect_uri: string;
	state: string | null;
	code_challenge: string;
	resource: string;
	scope: string;
	expires_at: number;
	created_at: number;
}

function mapOAuthTransaction(row: RawOAuthTransaction): OAuthTransaction {
	return {
		idHash: row.id_hash,
		clientId: row.client_id,
		accountId: row.account_id,
		redirectUri: row.redirect_uri,
		state: row.state,
		codeChallenge: row.code_challenge,
		resource: row.resource,
		scope: row.scope,
		expiresAt: row.expires_at,
		createdAt: row.created_at,
	};
}

export async function createOAuthTransaction(
	db: D1Database,
	input: {
		idHash: string;
		clientId: string;
		accountId: string | null;
		redirectUri: string;
		state: string | null;
		codeChallenge: string;
		resource: string;
		scope: string;
		expiresAt: number;
		createdAt: number;
	},
): Promise<void> {
	await run(
		db,
		`INSERT INTO oauth_transactions (id_hash, client_id, account_id, redirect_uri, state, code_challenge, resource, scope, expires_at, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		[
			input.idHash,
			input.clientId,
			input.accountId,
			input.redirectUri,
			input.state,
			input.codeChallenge,
			input.resource,
			input.scope,
			input.expiresAt,
			input.createdAt,
		],
	);
}

/** Bind an unclaimed transaction to the account that just signed in. */
export async function claimOAuthTransactionAccount(db: D1Database, idHash: string, accountId: string): Promise<boolean> {
	const changes = await run(
		db,
		'UPDATE oauth_transactions SET account_id = ? WHERE id_hash = ? AND account_id IS NULL',
		[accountId, idHash],
	);
	return changes === 1;
}

export async function getOAuthTransaction(db: D1Database, idHash: string): Promise<OAuthTransaction | null> {
	const row = await first<RawOAuthTransaction>(db, 'SELECT * FROM oauth_transactions WHERE id_hash = ?', [idHash]);
	return row ? mapOAuthTransaction(row) : null;
}

export async function deleteOAuthTransaction(db: D1Database, idHash: string): Promise<boolean> {
	const changes = await run(db, 'DELETE FROM oauth_transactions WHERE id_hash = ?', [idHash]);
	return changes === 1;
}

interface RawOAuthCode {
	code_hash: string;
	client_id: string;
	account_id: string;
	key_id: string;
	redirect_uri: string;
	code_challenge: string;
	resource: string;
	scope: string;
	expires_at: number;
	created_at: number;
}

function mapOAuthCode(row: RawOAuthCode): OAuthCode {
	return {
		codeHash: row.code_hash,
		clientId: row.client_id,
		accountId: row.account_id,
		keyId: row.key_id,
		redirectUri: row.redirect_uri,
		codeChallenge: row.code_challenge,
		resource: row.resource,
		scope: row.scope,
		expiresAt: row.expires_at,
		createdAt: row.created_at,
	};
}

export async function createOAuthCode(
	db: D1Database,
	input: {
		codeHash: string;
		clientId: string;
		accountId: string;
		keyId: string;
		redirectUri: string;
		codeChallenge: string;
		resource: string;
		scope: string;
		expiresAt: number;
		createdAt: number;
	},
): Promise<void> {
	await run(
		db,
		`INSERT INTO oauth_codes (code_hash, client_id, account_id, key_id, redirect_uri, code_challenge, resource, scope, expires_at, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		[
			input.codeHash,
			input.clientId,
			input.accountId,
			input.keyId,
			input.redirectUri,
			input.codeChallenge,
			input.resource,
			input.scope,
			input.expiresAt,
			input.createdAt,
		],
	);
}

export async function getOAuthCode(db: D1Database, codeHash: string): Promise<OAuthCode | null> {
	const row = await first<RawOAuthCode>(db, 'SELECT * FROM oauth_codes WHERE code_hash = ?', [codeHash]);
	return row ? mapOAuthCode(row) : null;
}

/** Delete an authorization code; returns false when another request already used it. */
export async function consumeOAuthCode(db: D1Database, codeHash: string): Promise<boolean> {
	const changes = await run(db, 'DELETE FROM oauth_codes WHERE code_hash = ?', [codeHash]);
	return changes === 1;
}

interface RawOAuthToken {
	token_hash: string;
	token_type: string;
	client_id: string;
	account_id: string;
	key_id: string;
	resource: string;
	scope: string;
	created_at: number;
	expires_at: number;
}

function mapOAuthToken(row: RawOAuthToken): OAuthToken {
	return {
		tokenHash: row.token_hash,
		tokenType: row.token_type === 'refresh' ? 'refresh' : 'access',
		clientId: row.client_id,
		accountId: row.account_id,
		keyId: row.key_id,
		resource: row.resource,
		scope: row.scope,
		createdAt: row.created_at,
		expiresAt: row.expires_at,
	};
}

export async function createOAuthToken(
	db: D1Database,
	input: {
		tokenHash: string;
		tokenType: 'access' | 'refresh';
		clientId: string;
		accountId: string;
		keyId: string;
		resource: string;
		scope: string;
		createdAt: number;
		expiresAt: number;
	},
): Promise<void> {
	await run(
		db,
		`INSERT INTO oauth_tokens (token_hash, token_type, client_id, account_id, key_id, resource, scope, created_at, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		[
			input.tokenHash,
			input.tokenType,
			input.clientId,
			input.accountId,
			input.keyId,
			input.resource,
			input.scope,
			input.createdAt,
			input.expiresAt,
		],
	);
}

export async function getOAuthToken(db: D1Database, tokenHash: string): Promise<OAuthToken | null> {
	const row = await first<RawOAuthToken>(db, 'SELECT * FROM oauth_tokens WHERE token_hash = ?', [tokenHash]);
	return row ? mapOAuthToken(row) : null;
}

/** Delete a token (used on refresh rotation and revocation). */
export async function deleteOAuthToken(db: D1Database, tokenHash: string): Promise<boolean> {
	const changes = await run(db, 'DELETE FROM oauth_tokens WHERE token_hash = ?', [tokenHash]);
	return changes === 1;
}

export interface OAuthGrantSummary {
	clientId: string;
	clientName: string;
	keyId: string;
	keyName: string;
	keyPrefix: string;
	resource: string;
	scope: string;
	createdAt: number;
	expiresAt: number;
	tokenCount: number;
	accessTokens: number;
	refreshTokens: number;
}

interface RawOAuthGrantSummary {
	client_id: string;
	client_name: string;
	key_id: string;
	key_name: string;
	key_prefix: string;
	resource: string;
	scope: string;
	created_at: number;
	expires_at: number;
	token_count: number;
	access_tokens: number;
	refresh_tokens: number;
}

/** Active OAuth grants for one account, grouped by client, key, resource and scope. */
export async function listOAuthGrantsForAccount(db: D1Database, accountId: string, now: number): Promise<OAuthGrantSummary[]> {
	const rows = await all<RawOAuthGrantSummary>(
		db,
		`SELECT t.client_id, c.name AS client_name, t.key_id, k.name AS key_name, k.prefix AS key_prefix,
			t.resource, t.scope, MIN(t.created_at) AS created_at, MAX(t.expires_at) AS expires_at,
			COUNT(*) AS token_count,
			SUM(CASE WHEN t.token_type = 'access' THEN 1 ELSE 0 END) AS access_tokens,
			SUM(CASE WHEN t.token_type = 'refresh' THEN 1 ELSE 0 END) AS refresh_tokens
		 FROM oauth_tokens t
		 JOIN oauth_clients c ON c.id = t.client_id
		 JOIN api_keys k ON k.id = t.key_id
		 WHERE t.account_id = ? AND t.expires_at > ?
		 GROUP BY t.client_id, t.key_id, t.resource, t.scope
		 ORDER BY created_at DESC`,
		[accountId, now],
	);
	return rows.map((row) => ({
		clientId: row.client_id,
		clientName: row.client_name,
		keyId: row.key_id,
		keyName: row.key_name,
		keyPrefix: row.key_prefix,
		resource: row.resource,
		scope: row.scope,
		createdAt: row.created_at,
		expiresAt: row.expires_at,
		tokenCount: row.token_count,
		accessTokens: row.access_tokens,
		refreshTokens: row.refresh_tokens,
	}));
}

/** Revoke one grant: its tokens and any still-pending codes are deleted. */
export async function revokeOAuthGrant(
	db: D1Database,
	accountId: string,
	grant: { clientId: string; keyId: string; resource: string; scope: string },
): Promise<number> {
	const params = [accountId, grant.clientId, grant.keyId, grant.resource, grant.scope];
	const where = 'account_id = ? AND client_id = ? AND key_id = ? AND resource = ? AND scope = ?';
	const [tokens, codes] = await db.batch([
		db.prepare(`DELETE FROM oauth_tokens WHERE ${where}`).bind(...params),
		db.prepare(`DELETE FROM oauth_codes WHERE ${where}`).bind(...params),
	]);
	return (tokens?.meta.changes ?? 0) + (codes?.meta.changes ?? 0);
}

/**
 * Delete expired OAuth rows so codes, transactions and tokens cannot accumulate
 * forever in D1. Called from the flows that create or look them up.
 */
export async function purgeExpiredOAuth(db: D1Database, now: number): Promise<void> {
	await db.batch([
		db.prepare('DELETE FROM oauth_codes WHERE expires_at <= ?').bind(now),
		db.prepare('DELETE FROM oauth_transactions WHERE expires_at <= ?').bind(now),
		db.prepare('DELETE FROM oauth_tokens WHERE expires_at <= ?').bind(now),
	]);
}

// -- settings ----------------------------------------------------------------

export async function getSetting(db: D1Database, key: string): Promise<string | null> {
	const row = await first<{ value: string }>(db, 'SELECT value FROM settings WHERE key = ?', [key]);
	return row?.value ?? null;
}

export async function setSetting(db: D1Database, key: string, value: string, now: number): Promise<void> {
	await run(
		db,
		`INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
		 ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		[key, value, now],
	);
}
