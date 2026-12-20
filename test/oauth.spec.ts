import { env, SELF } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';

import { getOAuthClient } from '../src/db/repo';
import { bytesToBase64Url, sha256Hex } from '../src/lib/crypto';
import { adminJson, adminOk, cookieFrom, ORIGIN, signUp, url } from './helpers';

const MODERN = '2026-07-28';
const REDIRECT = 'https://client.example/callback';
const VERIFIER = 'a'.repeat(64);

async function pkceChallenge(verifier: string): Promise<string> {
	const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
	return bytesToBase64Url(new Uint8Array(digest));
}

async function registerClient(method: string): Promise<{ client_id: string; client_secret?: string }> {
	const response = await SELF.fetch(url('/oauth/register'), {
		method: 'POST',
		headers: { 'content-type': 'application/json' },
		body: JSON.stringify({
			client_name: 'Test MCP client',
			redirect_uris: [REDIRECT],
			token_endpoint_auth_method: method,
		}),
	});
	expect(response.status).toBe(201);
	return (await response.json()) as { client_id: string; client_secret?: string };
}

function authorizeForm(fields: Record<string, string>): URLSearchParams {
	return new URLSearchParams({
		response_type: 'code',
		redirect_uri: REDIRECT,
		state: 'state-1',
		resource: ORIGIN,
		scope: 'mcp',
		...fields,
	});
}

interface AuthorizeTxn {
	txn: string;
	txnCookie: string;
	response: Response;
}

async function startAuthorize(cookie: string | null, clientId: string, challenge: string): Promise<AuthorizeTxn> {
	const query = authorizeForm({
		client_id: clientId,
		code_challenge: challenge,
		code_challenge_method: 'S256',
	});
	const response = await SELF.fetch(url('/oauth/authorize?' + query), {
		headers: cookie ? { cookie } : {},
	});
	const header = response.headers.get('set-cookie') ?? '';
	const match = /muse_oauth_txn=([^;]+)/.exec(header);
	if (!match) throw new Error(`expected a transaction cookie, got: ${header}`);
	const txn = decodeURIComponent(match[1]!);
	return { txn, txnCookie: `muse_oauth_txn=${match[1]!}`, response };
}

async function obtainCode(cookie: string, clientId: string, keyId: string, challenge: string): Promise<string> {
	const start = await startAuthorize(cookie, clientId, challenge);
	expect(start.response.status).toBe(200);

	const form = authorizeForm({
		client_id: clientId,
		code_challenge: challenge,
		code_challenge_method: 'S256',
		action: 'approve',
		key_id: keyId,
		txn: start.txn,
	});
	const response = await SELF.fetch(url('/oauth/authorize'), {
		method: 'POST',
		headers: { cookie: `${cookie}; ${start.txnCookie}`, 'content-type': 'application/x-www-form-urlencoded' },
		body: form.toString(),
		redirect: 'manual',
	});
	expect(response.status).toBe(302);
	const location = new URL(response.headers.get('location') ?? '');
	expect(location.origin + location.pathname).toBe(REDIRECT);
	expect(location.searchParams.get('state')).toBe('state-1');
	expect(location.searchParams.get('iss')).toBe(ORIGIN);
	const code = location.searchParams.get('code');
	expect(code).toBeTruthy();
	return code!;
}

async function seedAccount(): Promise<{ cookie: string; accountId: string; keyId: string; keyName: string }> {
	const { cookie, accountId } = await signUp('oauthuser');
	const created = await adminOk<{ data: { key: { id: string } } }>(cookie, '/api/admin/keys', {
		method: 'POST',
		body: { name: 'OAuth test key', grants: [] },
	});
	return { cookie, accountId, keyId: created.data.key.id, keyName: 'OAuth test key' };
}

describe('oauth metadata', () => {
	it('serves protected-resource metadata at the root and path-specific URLs', async () => {
		for (const path of ['/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/api/mcp']) {
			const response = await SELF.fetch(url(path));
			expect(response.status).toBe(200);
			const body = (await response.json()) as { resource: string; authorization_servers: string[] };
			expect(body.resource).toBe(ORIGIN);
			expect(body.authorization_servers).toEqual([ORIGIN]);
		}
	});

	it('serves authorization-server metadata with the supported methods', async () => {
		const response = await SELF.fetch(url('/.well-known/oauth-authorization-server'));
		expect(response.status).toBe(200);
		const body = (await response.json()) as {
			issuer: string;
			authorization_endpoint: string;
			token_endpoint: string;
			registration_endpoint: string;
			code_challenge_methods_supported: string[];
			token_endpoint_auth_methods_supported: string[];
		};
		expect(body.issuer).toBe(ORIGIN);
		expect(body.authorization_endpoint).toBe(`${ORIGIN}/oauth/authorize`);
		expect(body.token_endpoint).toBe(`${ORIGIN}/oauth/token`);
		expect(body.registration_endpoint).toBe(`${ORIGIN}/oauth/register`);
		expect(body.code_challenge_methods_supported).toEqual(['S256']);
		expect(body.token_endpoint_auth_methods_supported).toContain('client_secret_basic');
		expect(body.token_endpoint_auth_methods_supported).toContain('none');
	});

	it('points unauthenticated MCP clients at the protected-resource metadata', async () => {
		const response = await SELF.fetch(url('/api/mcp'), {
			method: 'POST',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
		});
		expect(response.status).toBe(401);
		const challenge = response.headers.get('www-authenticate') ?? '';
		expect(challenge).toContain('resource_metadata="' + ORIGIN + '/.well-known/oauth-protected-resource"');
	});
});

describe('oauth client registration', () => {
	it('mints a client secret for a confidential client and stores only its hash', async () => {
		const client = await registerClient('client_secret_basic');
		expect(client.client_id).toMatch(/^muse_oc_/);
		expect(client.client_secret).toMatch(/^muse_ocs_/);

		const stored = await getOAuthClient(env.DB, client.client_id);
		expect(stored?.clientSecretHash).toBe(await sha256Hex(client.client_secret!));
		expect(stored?.clientSecretHash).not.toBe(client.client_secret);
	});

	it('registers a public client without a secret', async () => {
		const client = await registerClient('none');
		expect(client.client_secret).toBeUndefined();
		const stored = await getOAuthClient(env.DB, client.client_id);
		expect(stored?.clientSecretHash).toBeNull();
	});

	it('rejects missing or unsafe redirect URIs', async () => {
		for (const payload of [
			{ client_name: 'x', redirect_uris: [] },
			{ client_name: 'x', redirect_uris: ['javascript:alert(1)'] },
			{ client_name: 'x', redirect_uris: ['data:text/html,hi'] },
			{ client_name: 'x', redirect_uris: ['http://example.com/callback'] },
			{ client_name: 'x', redirect_uris: ['https://user:pass@example.com/callback'] },
			{ client_name: 'x', redirect_uris: ['https://example.com/callback#frag'] },
			{ client_name: 'x', redirect_uris: ['myapp://callback'] },
		]) {
			const response = await SELF.fetch(url('/oauth/register'), {
				method: 'POST',
				headers: { 'content-type': 'application/json' },
				body: JSON.stringify(payload),
			});
			expect(response.status).toBe(400);
		}
	});

	it('allows HTTPS, loopback HTTP and registered custom schemes', async () => {
		for (const uri of [
			'https://client.example/callback',
			'http://localhost:8080/callback',
			'http://127.0.0.1:8080/callback',
			'http://[::1]:8080/callback',
			'cursor://anysphere.cursor-retrieval/callback',
			'com.example.app:/callback',
		]) {
			const response = await SELF.fetch(url('/oauth/register'), {
				method: 'POST',
				headers: { 'content-type': 'application/json' },
				body: JSON.stringify({ client_name: 'x', redirect_uris: [uri] }),
			});
			expect(response.status).toBe(201);
		}
	});
});

describe('oauth authorization code flow', () => {
	it('logs in, consents with a chosen API key, and exchanges PKCE + client secret for tokens', async () => {
		const { cookie, keyId, keyName } = await seedAccount();
		const client = await registerClient('client_secret_basic');
		const challenge = await pkceChallenge(VERIFIER);

		// GET authorize without a session shows the login page, not the consent form.
		const anonymous = await startAuthorize(null, client.client_id, challenge);
		expect(anonymous.response.status).toBe(200);
		expect(await anonymous.response.text()).toContain('Sign in to authorize');

		// The same request with the session cookie shows the consent page naming the key.
		const consent = await startAuthorize(cookie, client.client_id, challenge);
		expect(consent.response.status).toBe(200);
		const html = await consent.response.text();
		expect(consent.response.headers.get('content-security-policy')).not.toContain('form-action');
		expect(html).toContain('Authorize Test MCP client');
		expect(html).toContain(keyName);
		expect(html).toContain(`name="txn" value="${consent.txn}"`);

		const code = await obtainCode(cookie, client.client_id, keyId, challenge);
		const basic = btoa(`${client.client_id}:${client.client_secret}`);

		// A wrong secret is refused before any code is consumed.
		const badSecret = await SELF.fetch(url('/oauth/token'), {
			method: 'POST',
			headers: {
				'content-type': 'application/x-www-form-urlencoded',
				authorization: 'Basic ' + btoa(`${client.client_id}:wrong-secret`),
			},
			body: new URLSearchParams({
				grant_type: 'authorization_code',
				code,
				redirect_uri: REDIRECT,
				code_verifier: VERIFIER,
			}).toString(),
		});
		expect(badSecret.status).toBe(401);
		expect(((await badSecret.json()) as { error: string }).error).toBe('invalid_client');

		// A wrong verifier is refused.
		const badVerifier = await SELF.fetch(url('/oauth/token'), {
			method: 'POST',
			headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: 'Basic ' + basic },
			body: new URLSearchParams({
				grant_type: 'authorization_code',
				code,
				redirect_uri: REDIRECT,
				code_verifier: 'b'.repeat(64),
			}).toString(),
		});
		expect(badVerifier.status).toBe(400);
		expect(((await badVerifier.json()) as { error: string }).error).toBe('invalid_grant');

		const tokenResponse = await SELF.fetch(url('/oauth/token'), {
			method: 'POST',
			headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: 'Basic ' + basic },
			body: new URLSearchParams({
				grant_type: 'authorization_code',
				code,
				redirect_uri: REDIRECT,
				code_verifier: VERIFIER,
				resource: ORIGIN,
			}).toString(),
		});
		expect(tokenResponse.status).toBe(200);
		const tokens = (await tokenResponse.json()) as {
			access_token: string;
			refresh_token: string;
			token_type: string;
			expires_in: number;
		};
		expect(tokens.token_type).toBe('Bearer');
		expect(tokens.access_token).toMatch(/^muse_oat_/);
		expect(tokens.refresh_token).toMatch(/^muse_ort_/);
		expect(tokens.expires_in).toBeGreaterThan(0);

		// The authorization code is single-use.
		const replay = await SELF.fetch(url('/oauth/token'), {
			method: 'POST',
			headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: 'Basic ' + basic },
			body: new URLSearchParams({
				grant_type: 'authorization_code',
				code,
				redirect_uri: REDIRECT,
				code_verifier: VERIFIER,
			}).toString(),
		});
		expect(replay.status).toBe(400);

		// The access token works on MCP and resolves to the chosen key.
		const mcp = await SELF.fetch(url('/api/mcp'), {
			method: 'POST',
			headers: {
				authorization: `Bearer ${tokens.access_token}`,
				'content-type': 'application/json',
				'mcp-protocol-version': MODERN,
				'mcp-method': 'tools/call',
				'mcp-name': 'muse_catalog',
			},
			body: JSON.stringify({
				jsonrpc: '2.0',
				id: 1,
				method: 'tools/call',
				params: {
					name: 'muse_catalog',
					arguments: {},
					_meta: { 'io.modelcontextprotocol/protocolVersion': MODERN },
				},
			}),
		});
		expect(mcp.status).toBe(200);
		const rpc = (await mcp.json()) as {
			result: { structuredContent: { data: { key: { id: string; name: string } } } };
		};
		expect(rpc.result.structuredContent.data.key.id).toBe(keyId);
		expect(rpc.result.structuredContent.data.key.name).toBe(keyName);

		// Refresh rotates the refresh token.
		const refreshed = await SELF.fetch(url('/oauth/token'), {
			method: 'POST',
			headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: 'Basic ' + basic },
			body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token }).toString(),
		});
		expect(refreshed.status).toBe(200);
		const next = (await refreshed.json()) as { access_token: string; refresh_token: string };
		expect(next.access_token).not.toBe(tokens.access_token);
		expect(next.refresh_token).not.toBe(tokens.refresh_token);

		const reusedRefresh = await SELF.fetch(url('/oauth/token'), {
			method: 'POST',
			headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: 'Basic ' + basic },
			body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token }).toString(),
		});
		expect(reusedRefresh.status).toBe(400);
	});

	it('enforces the registered client authentication method', async () => {
		const { cookie, keyId } = await seedAccount();
		const client = await registerClient('client_secret_basic');
		const challenge = await pkceChallenge(VERIFIER);
		const code = await obtainCode(cookie, client.client_id, keyId, challenge);

		// Registered for client_secret_basic: placing the secret in the form is refused.
		const wrongMethod = await SELF.fetch(url('/oauth/token'), {
			method: 'POST',
			headers: { 'content-type': 'application/x-www-form-urlencoded' },
			body: new URLSearchParams({
				grant_type: 'authorization_code',
				client_id: client.client_id,
				client_secret: client.client_secret ?? '',
				code,
				redirect_uri: REDIRECT,
				code_verifier: VERIFIER,
			}).toString(),
		});
		expect(wrongMethod.status).toBe(401);
		expect(((await wrongMethod.json()) as { error: string }).error).toBe('invalid_client');

		// The same code still works with the registered method.
		const ok = await SELF.fetch(url('/oauth/token'), {
			method: 'POST',
			headers: {
				'content-type': 'application/x-www-form-urlencoded',
				authorization: 'Basic ' + btoa(`${client.client_id}:${client.client_secret}`),
			},
			body: new URLSearchParams({
				grant_type: 'authorization_code',
				code,
				redirect_uri: REDIRECT,
				code_verifier: VERIFIER,
			}).toString(),
		});
		expect(ok.status).toBe(200);
	});

	it('binds a consent transaction to the account that loaded it', async () => {
		const { cookie, keyId } = await seedAccount();
		const client = await registerClient('client_secret_basic');
		const challenge = await pkceChallenge(VERIFIER);
		const start = await startAuthorize(cookie, client.client_id, challenge);

		// A session for a different account cannot approve the first account's transaction.
		const second = await signUp('otheraccount');
		const secondKey = await adminOk<{ data: { key: { id: string } } }>(second.cookie, '/api/admin/keys', {
			method: 'POST',
			body: { name: 'Other key', grants: [] },
		});
		const form = authorizeForm({
			client_id: client.client_id,
			code_challenge: challenge,
			code_challenge_method: 'S256',
			action: 'approve',
			key_id: secondKey.data.key.id,
			txn: start.txn,
		});
		const wrongAccount = await SELF.fetch(url('/oauth/authorize'), {
			method: 'POST',
			headers: { cookie: `${second.cookie}; ${start.txnCookie}`, 'content-type': 'application/x-www-form-urlencoded' },
			body: form.toString(),
			redirect: 'manual',
		});
		expect(wrongAccount.status).toBe(403);

		// The original account can still use its own transaction.
		const rightForm = authorizeForm({
			client_id: client.client_id,
			code_challenge: challenge,
			code_challenge_method: 'S256',
			action: 'approve',
			key_id: keyId,
			txn: start.txn,
		});
		const rightAccount = await SELF.fetch(url('/oauth/authorize'), {
			method: 'POST',
			headers: { cookie: `${cookie}; ${start.txnCookie}`, 'content-type': 'application/x-www-form-urlencoded' },
			body: rightForm.toString(),
			redirect: 'manual',
		});
		expect(rightAccount.status).toBe(302);
	});

	it('allows a public client to exchange a code with PKCE alone', async () => {
		const { cookie, keyId } = await seedAccount();
		const client = await registerClient('none');
		const challenge = await pkceChallenge(VERIFIER);
		const code = await obtainCode(cookie, client.client_id, keyId, challenge);

		const response = await SELF.fetch(url('/oauth/token'), {
			method: 'POST',
			headers: { 'content-type': 'application/x-www-form-urlencoded' },
			body: new URLSearchParams({
				grant_type: 'authorization_code',
				client_id: client.client_id,
				code,
				redirect_uri: REDIRECT,
				code_verifier: VERIFIER,
			}).toString(),
		});
		expect(response.status).toBe(200);
		const body = (await response.json()) as { access_token: string };
		expect(body.access_token).toMatch(/^muse_oat_/);
	});

	it('rejects a redirect URI the client did not register', async () => {
		const client = await registerClient('client_secret_basic');
		const response = await SELF.fetch(
			url('/oauth/authorize?' + authorizeForm({ client_id: client.client_id, code_challenge: await pkceChallenge(VERIFIER), code_challenge_method: 'S256', redirect_uri: 'https://evil.example/callback' })),
		);
		expect(response.status).toBe(400);
	});

	it('redirects with access_denied when the user denies', async () => {
		const { cookie, keyId } = await seedAccount();
		const client = await registerClient('client_secret_basic');
		const challenge = await pkceChallenge(VERIFIER);
		const start = await startAuthorize(cookie, client.client_id, challenge);
		const form = authorizeForm({
			client_id: client.client_id,
			code_challenge: challenge,
			code_challenge_method: 'S256',
			action: 'deny',
			key_id: keyId,
			txn: start.txn,
		});
		const response = await SELF.fetch(url('/oauth/authorize'), {
			method: 'POST',
			headers: { cookie: `${cookie}; ${start.txnCookie}`, 'content-type': 'application/x-www-form-urlencoded' },
			body: form.toString(),
			redirect: 'manual',
		});
		expect(response.status).toBe(302);
		const location = new URL(response.headers.get('location') ?? '');
		expect(location.searchParams.get('error')).toBe('access_denied');
	});

	it('signs in through the authorize page login form when there is no session', async () => {
		await signUp('loginflow');
		const client = await registerClient('client_secret_basic');
		const challenge = await pkceChallenge(VERIFIER);
		const start = await startAuthorize(null, client.client_id, challenge);
		expect(start.response.status).toBe(200);
		const form = authorizeForm({
			client_id: client.client_id,
			code_challenge: challenge,
			code_challenge_method: 'S256',
			action: 'login',
			username: 'loginflow',
			password: 'password12345',
			txn: start.txn,
		});
		const response = await SELF.fetch(url('/oauth/authorize'), {
			method: 'POST',
			headers: { cookie: start.txnCookie, 'content-type': 'application/x-www-form-urlencoded' },
			body: form.toString(),
		});
		expect(response.status).toBe(200);
		expect(response.headers.get('set-cookie')).toBeTruthy();
		const sessionCookie = cookieFrom(response);
		expect(sessionCookie).toContain('muse_session=');
		const consentHtml = await response.text();
		expect(consentHtml).toContain('Authorize Test MCP client');

		// The same login transaction stays bound to the consent step, so the
		// newly minted session can approve it without loading a second page.
		expect(consentHtml).toContain(`name="txn" value="${start.txn}"`);
		const key = await adminOk<{ data: { key: { id: string } } }>(sessionCookie, '/api/admin/keys', {
			method: 'POST',
			body: { name: 'Login flow key', grants: [] },
		});
		const approveForm = authorizeForm({
			client_id: client.client_id,
			code_challenge: challenge,
			code_challenge_method: 'S256',
			action: 'approve',
			key_id: key.data.key.id,
			txn: start.txn,
		});
		const approved = await SELF.fetch(url('/oauth/authorize'), {
			method: 'POST',
			headers: { cookie: `${sessionCookie}; ${start.txnCookie}`, 'content-type': 'application/x-www-form-urlencoded' },
			body: approveForm.toString(),
			redirect: 'manual',
		});
		expect(approved.status).toBe(302);
		expect(new URL(approved.headers.get('location') ?? '').searchParams.get('code')).toBeTruthy();
	});

	it('requires a server-side transaction and matching cookie nonce on consent POSTs', async () => {
		const { cookie, keyId } = await seedAccount();
		const client = await registerClient('client_secret_basic');
		const challenge = await pkceChallenge(VERIFIER);

		const approve = (overrides: Record<string, string>, cookies: string = cookie) => {
			const form = authorizeForm({
				client_id: client.client_id,
				code_challenge: challenge,
				code_challenge_method: 'S256',
				action: 'approve',
				key_id: keyId,
				...overrides,
			});
			return SELF.fetch(url('/oauth/authorize'), {
				method: 'POST',
				headers: { cookie: cookies, 'content-type': 'application/x-www-form-urlencoded' },
				body: form.toString(),
				redirect: 'manual',
			});
		};

		// No transaction token at all: a plain cross-site form looks like this.
		expect((await approve({})).status).toBe(403);

		// A made-up transaction token does not exist server-side.
		expect((await approve({ txn: 'not-a-real-transaction' }, `${cookie}; muse_oauth_txn=not-a-real-transaction`)).status).toBe(400);

		// A valid token without the matching cookie is refused (cross-site cannot set it).
		const start = await startAuthorize(cookie, client.client_id, challenge);
		expect((await approve({ txn: start.txn })).status).toBe(403);
		expect((await approve({ txn: start.txn }, `${cookie}; muse_oauth_txn=wrong`)).status).toBe(403);

		// The stored transaction is authoritative: extra redirect_uri/state values in
		// the POST body are ignored, and the redirect still uses the original ones.
		const tampered = await approve(
			{ txn: start.txn, redirect_uri: 'https://other.example/callback', state: 'attacker' },
			`${cookie}; ${start.txnCookie}`,
		);
		expect(tampered.status).toBe(302);
		const tamperedLocation = new URL(tampered.headers.get('location') ?? '');
		expect(tamperedLocation.origin + tamperedLocation.pathname).toBe(REDIRECT);
		expect(tamperedLocation.searchParams.get('state')).toBe('state-1');
		expect(tamperedLocation.searchParams.get('code')).toBeTruthy();

		// A transaction is single-use.
		const startAgain = await startAuthorize(cookie, client.client_id, challenge);
		expect((await approve({ txn: startAgain.txn }, `${cookie}; ${startAgain.txnCookie}`)).status).toBe(302);
		const replay = await approve({ txn: startAgain.txn }, `${cookie}; ${startAgain.txnCookie}`);
		expect(replay.status).toBe(400);
	});

	it('does not echo redirect_uri, state or empty optional hidden fields into the forms', async () => {
		const { cookie } = await seedAccount();
		const client = await registerClient('client_secret_basic');
		const challenge = await pkceChallenge(VERIFIER);
		const state = '<script>alert(1)</script>';
		const query = authorizeForm({
			client_id: client.client_id,
			code_challenge: challenge,
			code_challenge_method: 'S256',
			state,
		});

		const start = await SELF.fetch(url('/oauth/authorize?' + query), { headers: { cookie } });
		expect(start.status).toBe(200);
		const html = await start.text();
		// The redirect URI and state never appear in the page, raw or escaped.
		expect(html).not.toContain('client.example');
		expect(html).not.toContain(state);
		expect(html).not.toContain('&lt;script&gt;');
		// Only the transaction token is a hidden authorization field.
		expect(html).toContain('name="txn"');
		for (const name of ['redirect_uri', 'state', 'resource', 'scope', 'client_id', 'code_challenge', 'response_type']) {
			expect(html).not.toContain(`name="${name}"`);
		}
		expect(html).not.toContain('value=""');
	});

	it('purges expired codes, transactions and tokens when an OAuth flow runs', async () => {
		const { cookie, accountId, keyId } = await seedAccount();
		const client = await registerClient('client_secret_basic');
		const challenge = await pkceChallenge(VERIFIER);
		const now = Date.now();

		const insertTxn = env.DB.prepare(
			'INSERT INTO oauth_transactions (id_hash, client_id, redirect_uri, state, code_challenge, resource, scope, expires_at, created_at) VALUES (?, ?, ?, NULL, ?, ?, ?, ?, ?)',
		).bind('expired-txn', client.client_id, REDIRECT, challenge, ORIGIN, 'mcp', now - 1000, now - 2000);
		const insertCode = env.DB.prepare(
			'INSERT INTO oauth_codes (code_hash, client_id, account_id, key_id, redirect_uri, code_challenge, resource, scope, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
		).bind('expired-code', client.client_id, accountId, keyId, REDIRECT, challenge, ORIGIN, 'mcp', now - 1000, now - 2000);
		const insertExpiredToken = env.DB.prepare(
			"INSERT INTO oauth_tokens (token_hash, token_type, client_id, account_id, key_id, resource, scope, created_at, expires_at) VALUES (?, 'access', ?, ?, ?, ?, ?, ?, ?)",
		).bind('expired-token', client.client_id, accountId, keyId, ORIGIN, 'mcp', now - 2000, now - 1000);
		const insertLiveToken = env.DB.prepare(
			"INSERT INTO oauth_tokens (token_hash, token_type, client_id, account_id, key_id, resource, scope, created_at, expires_at) VALUES (?, 'access', ?, ?, ?, ?, ?, ?, ?)",
		).bind('live-token', client.client_id, accountId, keyId, ORIGIN, 'mcp', now, now + 60_000);
		await env.DB.batch([insertTxn, insertCode, insertExpiredToken, insertLiveToken]);

		const count = async (table: string, column: string, value: string): Promise<number> => {
			const row = await env.DB.prepare(`SELECT COUNT(*) AS n FROM ${table} WHERE ${column} = ?`).bind(value).first<{ n: number }>();
			return row?.n ?? 0;
		};

		// Creating a new authorization transaction cleans every expired OAuth row.
		const start = await startAuthorize(cookie, client.client_id, challenge);
		expect(start.response.status).toBe(200);
		expect(await count('oauth_transactions', 'id_hash', 'expired-txn')).toBe(0);
		expect(await count('oauth_codes', 'code_hash', 'expired-code')).toBe(0);
		expect(await count('oauth_tokens', 'token_hash', 'expired-token')).toBe(0);
		// A live token is kept.
		expect(await count('oauth_tokens', 'token_hash', 'live-token')).toBe(1);

		// A token-endpoint lookup also cleans expired rows.
		await env.DB.prepare(
			'INSERT INTO oauth_codes (code_hash, client_id, account_id, key_id, redirect_uri, code_challenge, resource, scope, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
		).bind('expired-code-2', client.client_id, accountId, keyId, REDIRECT, challenge, ORIGIN, 'mcp', now - 1000, now - 2000).run();
		await SELF.fetch(url('/oauth/token'), {
			method: 'POST',
			headers: { 'content-type': 'application/x-www-form-urlencoded' },
			body: new URLSearchParams({ grant_type: 'authorization_code', code: 'nope', redirect_uri: REDIRECT, code_verifier: VERIFIER }).toString(),
		});
		expect(await count('oauth_codes', 'code_hash', 'expired-code-2')).toBe(0);
	});

	it('lists active OAuth grants and revokes tokens and pending codes', async () => {
		const { cookie, accountId, keyId, keyName } = await seedAccount();
		const client = await registerClient('none');
		const challenge = await pkceChallenge(VERIFIER);
		const code = await obtainCode(cookie, client.client_id, keyId, challenge);
		const tokenResponse = await SELF.fetch(url('/oauth/token'), {
			method: 'POST',
			headers: { 'content-type': 'application/x-www-form-urlencoded' },
			body: new URLSearchParams({
				grant_type: 'authorization_code',
				client_id: client.client_id,
				code,
				redirect_uri: REDIRECT,
				code_verifier: VERIFIER,
			}).toString(),
		});
		expect(tokenResponse.status).toBe(200);
		const tokens = (await tokenResponse.json()) as { access_token: string; refresh_token: string };

		const listed = await adminOk<{
			data: {
				grants: Array<{
					clientId: string;
					clientName: string;
					keyId: string;
					keyName: string;
					resource: string;
					scope: string;
					tokenCount: number;
					accessTokens: number;
					refreshTokens: number;
				}>;
			};
		}>(cookie, '/api/admin/oauth');
		expect(listed.data.grants).toHaveLength(1);
		expect(listed.data.grants[0]).toMatchObject({
			clientId: client.client_id,
			clientName: 'Test MCP client',
			keyId,
			keyName,
			resource: ORIGIN,
			scope: 'mcp',
			tokenCount: 2,
			accessTokens: 1,
			refreshTokens: 1,
		});

		// A pending code for the same grant is also removed on revoke.
		await env.DB.prepare(
			'INSERT INTO oauth_codes (code_hash, client_id, account_id, key_id, redirect_uri, code_challenge, resource, scope, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
		).bind('pending-code', client.client_id, accountId, keyId, REDIRECT, challenge, ORIGIN, 'mcp', Date.now() + 60_000, Date.now()).run();

		const revoked = await adminJson<{ data: { revoked: number } }>(cookie, '/api/admin/oauth/grants', {
			method: 'DELETE',
			body: { clientId: client.client_id, keyId, resource: ORIGIN, scope: 'mcp' },
		});
		expect(revoked.status).toBe(200);
		expect(revoked.body.data.revoked).toBe(3);

		const after = await adminOk<{ data: { grants: unknown[] } }>(cookie, '/api/admin/oauth');
		expect(after.data.grants).toHaveLength(0);

		// Both the access token and the refresh token stop working.
		const mcp = await SELF.fetch(url('/api/mcp'), {
			method: 'POST',
			headers: { authorization: `Bearer ${tokens.access_token}`, 'content-type': 'application/json' },
			body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
		});
		expect(mcp.status).toBe(401);
		const refresh = await SELF.fetch(url('/oauth/token'), {
			method: 'POST',
			headers: { 'content-type': 'application/x-www-form-urlencoded' },
			body: new URLSearchParams({
				grant_type: 'refresh_token',
				client_id: client.client_id,
				refresh_token: tokens.refresh_token,
			}).toString(),
		});
		expect(refresh.status).toBe(400);
	});

	it('requires the transaction cookie on login POSTs too', async () => {
		await signUp('logincsrf');
		const client = await registerClient('client_secret_basic');
		const challenge = await pkceChallenge(VERIFIER);
		const start = await startAuthorize(null, client.client_id, challenge);
		const body = authorizeForm({
			client_id: client.client_id,
			code_challenge: challenge,
			code_challenge_method: 'S256',
			action: 'login',
			username: 'logincsrf',
			password: 'password12345',
			txn: start.txn,
		}).toString();

		// Without the browser nonce cookie, the login POST is refused even though
		// the server-side transaction exists.
		const withoutCookie = await SELF.fetch(url('/oauth/authorize'), {
			method: 'POST',
			headers: { 'content-type': 'application/x-www-form-urlencoded' },
			body,
		});
		expect(withoutCookie.status).toBe(403);
		expect(withoutCookie.headers.get('set-cookie')).toBeNull();
	});
});
