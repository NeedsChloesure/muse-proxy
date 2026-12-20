/**
 * The OAuth 2.1 authorization server for MCP clients.
 *
 * `/api/mcp` still accepts a `muse_...` API key, but MCP clients expect to log
 * in with OAuth and store an access token plus an optional client secret. This
 * module implements the pieces those clients discover:
 *
 *   - RFC 9728 protected-resource metadata at
 *     `/.well-known/oauth-protected-resource` (and the path-specific variant);
 *   - RFC 8414 authorization-server metadata;
 *   - RFC 7591 dynamic client registration, with public PKCE-only clients and
 *     confidential clients that receive a client secret (stored hashed).
 *     CIMD is not advertised, so MCP clients fall back to DCR;
 *   - authorization code + PKCE (S256 only) with a login/consent page served by
 *     this Worker;
 *   - rotating refresh tokens and RFC 7009 revocation.
 *
 * The consent page asks the signed-in user which of their existing API keys the
 * client should act as. Issued access tokens resolve to that key, so OAuth adds
 * a login method without adding a second permission model: grants, ceilings,
 * expiry and notices stay exactly where they were.
 *
 * Resource indicators (RFC 8707) bind every token to this deployment's origin,
 * and `resolveAgentIdentity` checks that audience on every bearer request.
 */

import { configFrom } from '../config';
import { createSessionCookie, isKeyUsable, resolveSessionIdentity } from '../auth/middleware';
import * as repo from '../db/repo';
import { parseCookies } from '../lib/session';
import {
	bytesToBase64Url,
	hashPassword,
	randomToken,
	sha256Hex,
	timingSafeEqual,
	verifyPassword,
} from '../lib/crypto';
import type { Account, ApiKey, OAuthClient } from '../types';
import { htmlError, htmlResponse, renderConsentPage, renderLoginPage } from './pages';

const ACCESS_TOKEN_TTL_SECONDS = 3600;
const REFRESH_TOKEN_TTL_SECONDS = 30 * 86_400;
const CODE_TTL_MS = 10 * 60 * 1000;
const TXN_TTL_MS = 10 * 60 * 1000;
const OAUTH_TXN_COOKIE = 'muse_oauth_txn';
const MAX_FORM_BYTES = 64 * 1024;
const MAX_FAILED_LOGINS = 10;
const LOCKOUT_MS = 15 * 60 * 1000;
const AUTH_METHODS = ['client_secret_basic', 'client_secret_post', 'none'] as const;
const SCOPE = 'mcp';
const VERIFIER_PATTERN = /^[A-Za-z0-9\-._~]{43,128}$/;
const CODE_CHALLENGE_PATTERN = /^[A-Za-z0-9\-._~]{43,128}$/;

const encoder = new TextEncoder();

type AuthMethod = (typeof AUTH_METHODS)[number];

/** Return null for any path this module does not own. */
export async function handleOAuthRequest(request: Request, env: Env): Promise<Response | null> {
	const path = new URL(request.url).pathname;
	try {
		if (
			path === '/.well-known/oauth-protected-resource' ||
			path === '/.well-known/oauth-protected-resource/api/mcp'
		) {
			if (request.method !== 'GET') return methodNotAllowed('GET');
			return jsonResponse(protectedResourceMetadata(new URL(request.url).origin));
		}

		if (path === '/.well-known/oauth-authorization-server' || path === '/.well-known/openid-configuration') {
			if (request.method !== 'GET') return methodNotAllowed('GET');
			return jsonResponse(authorizationServerMetadata(new URL(request.url).origin));
		}

		if (path === '/oauth/register') {
			if (request.method !== 'POST') return methodNotAllowed('POST');
			return await handleRegister(request, env);
		}

		if (path === '/oauth/authorize') {
			if (request.method === 'GET') return await handleAuthorizeGet(request, env);
			if (request.method === 'POST') return await handleAuthorizePost(request, env);
			return methodNotAllowed('GET, POST');
		}

		if (path === '/oauth/token') {
			if (request.method !== 'POST') return methodNotAllowed('POST');
			return await handleToken(request, env);
		}

		if (path === '/oauth/revoke') {
			if (request.method !== 'POST') return methodNotAllowed('POST');
			return await handleRevoke(request, env);
		}

		return null;
	} catch (error) {
		console.error('oauth.request_failed', error);
		if (path === '/oauth/authorize') return htmlError(500, 'Server error', 'The authorization request could not be completed.');
		return oauthError('server_error', 'The request could not be completed.', 500);
	}
}

// -- metadata -----------------------------------------------------------------

function protectedResourceMetadata(origin: string): Record<string, unknown> {
	return {
		resource: origin,
		authorization_servers: [origin],
		bearer_methods_supported: ['header'],
		scopes_supported: [SCOPE],
		resource_name: 'Muse Proxy MCP',
	};
}

function authorizationServerMetadata(origin: string): Record<string, unknown> {
	return {
		issuer: origin,
		authorization_endpoint: `${origin}/oauth/authorize`,
		token_endpoint: `${origin}/oauth/token`,
		registration_endpoint: `${origin}/oauth/register`,
		revocation_endpoint: `${origin}/oauth/revoke`,
		response_types_supported: ['code'],
		grant_types_supported: ['authorization_code', 'refresh_token'],
		code_challenge_methods_supported: ['S256'],
		token_endpoint_auth_methods_supported: [...AUTH_METHODS],
		revocation_endpoint_auth_methods_supported: [...AUTH_METHODS],
		scopes_supported: [SCOPE],
		authorization_response_iss_parameter_supported: true,
	};
}

// -- dynamic client registration ---------------------------------------------

async function handleRegister(request: Request, env: Env): Promise<Response> {
	let body: unknown;
	try {
		body = await request.json();
	} catch {
		return oauthError('invalid_client_metadata', 'Request body must be a JSON object.', 400);
	}
	if (!isRecord(body)) return oauthError('invalid_client_metadata', 'Request body must be a JSON object.', 400);

	const rawUris = body.redirect_uris;
	if (!Array.isArray(rawUris) || rawUris.length === 0 || rawUris.length > 10) {
		return oauthError('invalid_redirect_uri', "'redirect_uris' must be an array of 1 to 10 URIs.", 400);
	}
	const redirectUris: string[] = [];
	for (const raw of rawUris) {
		if (!validRedirectUri(raw, env)) {
			return oauthError('invalid_redirect_uri', `'${String(raw)}' is not an allowed redirect URI.`, 400);
		}
		redirectUris.push(raw);
	}

	const rawMethod = body.token_endpoint_auth_method;
	if (rawMethod !== undefined && (typeof rawMethod !== 'string' || !AUTH_METHODS.includes(rawMethod as AuthMethod))) {
		return oauthError(
			'invalid_client_metadata',
			`'token_endpoint_auth_method' must be one of: ${AUTH_METHODS.join(', ')}.`,
			400,
		);
	}
	const method: AuthMethod = rawMethod === undefined ? 'client_secret_basic' : (rawMethod as AuthMethod);

	const grantTypes = body.grant_types;
	if (
		grantTypes !== undefined &&
		(!Array.isArray(grantTypes) ||
			!grantTypes.includes('authorization_code') ||
			grantTypes.some((entry) => entry !== 'authorization_code' && entry !== 'refresh_token'))
	) {
		return oauthError('invalid_client_metadata', "'grant_types' may only contain authorization_code and refresh_token.", 400);
	}
	const responseTypes = body.response_types;
	if (responseTypes !== undefined && (!Array.isArray(responseTypes) || responseTypes.some((entry) => entry !== 'code'))) {
		return oauthError('invalid_client_metadata', "'response_types' may only contain code.", 400);
	}

	const name =
		typeof body.client_name === 'string' && body.client_name.trim().length > 0
			? body.client_name.trim().slice(0, 100)
			: 'MCP client';

	const clientId = 'muse_oc_' + randomToken(18);
	const secret = method === 'none' ? null : 'muse_ocs_' + randomToken(32);
	const now = Date.now();

	await repo.createOAuthClient(env.DB, {
		id: clientId,
		name,
		redirectUris,
		tokenEndpointAuthMethod: method,
		clientSecretHash: secret === null ? null : await sha256Hex(secret),
		createdAt: now,
	});

	return jsonResponse(
		{
			client_id: clientId,
			...(secret === null ? {} : { client_secret: secret, client_secret_expires_at: 0 }),
			client_id_issued_at: Math.floor(now / 1000),
			client_name: name,
			redirect_uris: redirectUris,
			token_endpoint_auth_method: method,
			grant_types: ['authorization_code', 'refresh_token'],
			response_types: ['code'],
		},
		201,
	);
}

/** Schemes the browser or OS could treat as executable/privileged, never redirect targets. */
const DISALLOWED_SCHEMES = new Set([
	'javascript',
	'data',
	'vbscript',
	'file',
	'blob',
	'about',
	'view-source',
	'ftp',
	'ws',
	'wss',
	'mailto',
	'tel',
	'urn',
	'chrome',
	'chrome-extension',
	'edge',
	'moz-extension',
]);

function registeredCustomSchemes(env: Env): string[] {
	return (env.OAUTH_CUSTOM_SCHEMES ?? '')
		.split(',')
		.map((entry) => entry.trim().toLowerCase())
		.filter(Boolean);
}

function isLoopbackHost(hostname: string): boolean {
	const host = hostname.toLowerCase();
	if (host === 'localhost' || host === '[::1]' || host === '::1') return true;
	const match = /^127\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
	if (!match) return false;
	return match.slice(1).every((part) => Number(part) <= 255);
}

/**
 * Allow only HTTPS, HTTP on a loopback host, or a private-use custom scheme.
 *
 * A custom scheme is accepted when it is reverse-DNS style (contains a dot, per
 * RFC 8252) or explicitly listed in OAUTH_CUSTOM_SCHEMES by the operator. That
 * keeps arbitrary schemes and off-site HTTP redirects out of the consent flow.
 */
function validRedirectUri(value: unknown, env: Env): value is string {
	if (typeof value !== 'string' || value.length === 0 || value.length > 2048) return false;
	let url: URL;
	try {
		url = new URL(value);
	} catch {
		return false;
	}
	if (url.hash || url.username || url.password) return false;

	const protocol = url.protocol.toLowerCase();
	if (protocol === 'https:') return url.hostname.length > 0;
	if (protocol === 'http:') return isLoopbackHost(url.hostname);

	const scheme = protocol.slice(0, -1);
	if (!scheme || DISALLOWED_SCHEMES.has(scheme)) return false;
	const allowed = scheme.includes('.') || registeredCustomSchemes(env).includes(scheme);
	if (!allowed) return false;
	// The target must name something to open (a host or a non-root path).
	return url.hostname.length > 0 || url.pathname.length > 1;
}

// -- authorization endpoint ---------------------------------------------------

interface ValidAuthorize {
	clientId: string;
	redirectUri: string;
	state: string | null;
	codeChallenge: string;
	resource: string;
	scope: string;
	client: OAuthClient;
}

type AuthorizeResult = { ok: true; value: ValidAuthorize } | { ok: false; response: Response };

async function validateAuthorize(env: Env, request: Request, params: URLSearchParams): Promise<AuthorizeResult> {
	const origin = new URL(request.url).origin;
	const clientId = params.get('client_id') ?? '';
	const redirectUri = params.get('redirect_uri') ?? '';
	if (!clientId || !redirectUri) {
		return { ok: false, response: htmlError(400, 'Invalid authorization request', 'client_id and redirect_uri are required.') };
	}

	const client = await repo.getOAuthClient(env.DB, clientId);
	if (!client) {
		return { ok: false, response: htmlError(400, 'Invalid authorization request', 'Unknown client_id.') };
	}
	if (!validRedirectUri(redirectUri, env) || !client.redirectUris.includes(redirectUri)) {
		return {
			ok: false,
			response: htmlError(400, 'Invalid authorization request', 'redirect_uri is not registered for this client.'),
		};
	}

	const stateRaw = params.get('state');
	const state = stateRaw === null || stateRaw.length === 0 ? null : stateRaw.slice(0, 2048);
	const redirectError = (error: string, description: string) => ({
		ok: false as const,
		response: redirectWithError(origin, redirectUri, error, description, state),
	});

	if (params.get('response_type') !== 'code') {
		return redirectError('unsupported_response_type', "Only response_type 'code' is supported.");
	}

	const codeChallenge = params.get('code_challenge') ?? '';
	if (codeChallenge.length === 0) {
		return redirectError('invalid_request', 'PKCE code_challenge is required.');
	}
	if (!CODE_CHALLENGE_PATTERN.test(codeChallenge)) {
		return redirectError('invalid_request', 'code_challenge is malformed.');
	}
	if (params.get('code_challenge_method') !== 'S256') {
		return redirectError('invalid_request', "Only PKCE code_challenge_method 'S256' is supported.");
	}

	const resource = normalizeResource(origin, params.get('resource'));
	if (resource === null) {
		return redirectError('invalid_target', `resource must be this deployment (${origin}).`);
	}

	const scopeRaw = (params.get('scope') ?? '').trim();
	if (scopeRaw.length > 0) {
		const requested = scopeRaw.split(/\s+/);
		if (requested.some((entry) => entry !== SCOPE)) {
			return redirectError('invalid_scope', `Only the scope '${SCOPE}' is supported.`);
		}
	}

	return {
		ok: true,
		value: { clientId, redirectUri, state, codeChallenge, resource, scope: SCOPE, client },
	};
}

/** Rewrite the advertised resource or MCP endpoint URL into this deployment's origin. */
function normalizeResource(origin: string, raw: string | null): string | null {
	if (raw === null || raw.length === 0) return origin;
	let url: URL;
	try {
		url = new URL(raw);
	} catch {
		return null;
	}
	if (url.search || url.hash) return null;
	const path = url.pathname.replace(/\/+$/, '');
	if (url.origin !== origin) return null;
	if (path === '' || path === '/api/mcp') return origin;
	return null;
}

async function handleAuthorizeGet(request: Request, env: Env): Promise<Response> {
	const origin = new URL(request.url).origin;
	const validated = await validateAuthorize(env, request, new URL(request.url).searchParams);
	if (!validated.ok) return validated.response;
	const auth = validated.value;

	const session = await resolveSessionIdentity(env, request);
	const txnToken = randomToken(32);
	const txnCookie = oauthTxnCookie(txnToken);
	const now = Date.now();
	await repo.purgeExpiredOAuth(env.DB, now);
	await repo.createOAuthTransaction(env.DB, {
		idHash: await sha256Hex(txnToken),
		clientId: auth.clientId,
		accountId: session?.account.id ?? null,
		redirectUri: auth.redirectUri,
		state: auth.state,
		codeChallenge: auth.codeChallenge,
		resource: auth.resource,
		scope: auth.scope,
		expiresAt: now + TXN_TTL_MS,
		createdAt: now,
	});

	if (!session) {
		return htmlResponse(
			renderLoginPage({ origin, clientName: auth.client.name, error: null, username: '', txnToken }),
			200,
			{ 'set-cookie': txnCookie },
		);
	}

	const keys = await activeKeys(env, session.account.id);
	return htmlResponse(
		renderConsentPage({
			origin,
			clientName: auth.client.name,
			username: session.account.username,
			keys,
			error: null,
			txnToken,
		}),
		200,
		{ 'set-cookie': txnCookie },
	);
}

async function handleAuthorizePost(request: Request, env: Env): Promise<Response> {
	const origin = new URL(request.url).origin;
	const crossSite = checkSameOrigin(request);
	if (crossSite) return crossSite;

	const bytes = await request.arrayBuffer();
	if (bytes.byteLength > MAX_FORM_BYTES) {
		return htmlError(413, 'Request too large', 'The authorization form is too large.');
	}
	const form = new URLSearchParams(new TextDecoder().decode(bytes));

	// The hidden token must equal the HttpOnly cookie from GET /oauth/authorize,
	// and the row must still exist. A cross-site form has neither.
	const txnToken = form.get('txn') ?? '';
	const cookieToken = parseCookies(request.headers.get('cookie') ?? null)[OAUTH_TXN_COOKIE] ?? '';
	if (!txnToken || !cookieToken || !safeEqual(txnToken, cookieToken)) {
		return htmlError(403, 'Invalid authorization form', 'Reload the authorization page and try again.');
	}
	const now = Date.now();
	await repo.purgeExpiredOAuth(env.DB, now);
	const txnHash = await sha256Hex(txnToken);
	const txn = await repo.getOAuthTransaction(env.DB, txnHash);
	if (!txn || txn.expiresAt <= now) {
		return htmlError(400, 'Authorization expired', 'Reload the authorization page and try again.');
	}

	// The stored transaction is authoritative. Client-supplied authorization
	// parameters in the POST body are ignored.
	const client = await repo.getOAuthClient(env.DB, txn.clientId);
	if (!client) {
		return htmlError(400, 'Invalid authorization request', 'Reload the authorization page and try again.');
	}

	const action = form.get('action');
	if (action === 'login') {
		const username = (form.get('username') ?? '').trim();
		const password = form.get('password') ?? '';
		const result = await verifyLogin(env, username, password);
		if (!result.ok) {
			const status = result.status === 429 ? 429 : 401;
			return htmlResponse(
				renderLoginPage({ origin, clientName: client.name, error: result.message, username, txnToken }),
				status,
			);
		}
		// Bind the transaction to the account that logged in; a transaction
		// started in another account's session cannot be taken over here.
		if (txn.accountId === null) {
			const claimed = await repo.claimOAuthTransactionAccount(env.DB, txnHash, result.account.id);
			if (!claimed) {
				return htmlError(403, 'Session changed', 'Reload the authorization page and try again.');
			}
		} else if (txn.accountId !== result.account.id) {
			return htmlError(403, 'Session changed', 'Reload the authorization page and try again.');
		}

		const cookie = await createSessionCookie(env, result.account.id, request.headers.get('user-agent'));
		const keys = await activeKeys(env, result.account.id);
		return htmlResponse(
			renderConsentPage({
				origin,
				clientName: client.name,
				username: result.account.username,
				keys,
				error: null,
				txnToken,
			}),
			200,
			{ 'set-cookie': cookie },
		);
	}

	if (action === 'deny') {
		await repo.deleteOAuthTransaction(env.DB, txnHash);
		return redirectWithError(origin, txn.redirectUri, 'access_denied', 'The user denied the authorization request.', txn.state, {
			'set-cookie': clearOAuthTxnCookie(),
		});
	}

	if (action !== 'approve') {
		return htmlError(400, 'Invalid request', 'Unknown authorization action.');
	}

	const session = await resolveSessionIdentity(env, request);
	if (!session) {
		return htmlResponse(
			renderLoginPage({ origin, clientName: client.name, error: 'Your session expired. Sign in again.', username: '', txnToken }),
			401,
		);
	}
	if (txn.accountId === null || txn.accountId !== session.account.id) {
		return htmlError(403, 'Session changed', 'Sign in again and reload the authorization page.');
	}

	const keyId = form.get('key_id') ?? '';
	const key = await repo.getApiKey(env.DB, keyId);
	if (!key || key.accountId !== session.account.id || !isKeyUsable(key, Date.now())) {
		const keys = await activeKeys(env, session.account.id);
		return htmlResponse(
			renderConsentPage({
				origin,
				clientName: client.name,
				username: session.account.username,
				keys,
				error: 'Choose one of your active API keys.',
				txnToken,
			}),
			400,
		);
	}

	// One transaction can issue at most one code, even under concurrent submits.
	if (!(await repo.deleteOAuthTransaction(env.DB, txnHash))) {
		return htmlError(400, 'Authorization expired', 'This authorization request was already used. Reload the authorization page.');
	}

	const code = 'muse_oac_' + randomToken(32);
	await repo.createOAuthCode(env.DB, {
		codeHash: await sha256Hex(code),
		clientId: txn.clientId,
		accountId: session.account.id,
		keyId: key.id,
		redirectUri: txn.redirectUri,
		codeChallenge: txn.codeChallenge,
		resource: txn.resource,
		scope: txn.scope,
		expiresAt: now + CODE_TTL_MS,
		createdAt: now,
	});

	return oauthRedirect(
		origin,
		txn.redirectUri,
		{ code, ...(txn.state === null ? {} : { state: txn.state }) },
		{ 'set-cookie': clearOAuthTxnCookie() },
	);
}

async function activeKeys(env: Env, accountId: string): Promise<ApiKey[]> {
	const now = Date.now();
	const keys = await repo.listApiKeys(env.DB, accountId);
	return keys.filter((key) => isKeyUsable(key, now));
}

/** The authorization endpoint renders our own pages, so reject cross-site POSTs. */
function checkSameOrigin(request: Request): Response | null {
	const origin = new URL(request.url).origin;
	const requestOrigin = request.headers.get('origin');
	if (requestOrigin && requestOrigin !== origin) {
		return htmlError(403, 'Cross-site request blocked', 'Authorization must be submitted from this site.');
	}
	const fetchSite = request.headers.get('sec-fetch-site');
	if (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') {
		return htmlError(403, 'Cross-site request blocked', 'Authorization must be submitted from this site.');
	}
	return null;
}

type LoginResult = { ok: true; account: Account } | { ok: false; status: number; message: string };

async function verifyLogin(env: Env, username: string, password: string): Promise<LoginResult> {
	if (!username || !password) return { ok: false, status: 400, message: 'Enter your username and password.' };

	const config = configFrom(env);
	const now = Date.now();
	const account = await repo.getAccountByUsername(env.DB, username);
	if (!account) {
		await hashPassword(password, config.pbkdf2Iterations);
		return { ok: false, status: 401, message: 'Incorrect username or password.' };
	}
	if (account.disabledAt !== null) {
		await hashPassword(password, config.pbkdf2Iterations);
		return { ok: false, status: 403, message: 'This account is disabled.' };
	}
	if (account.lockedUntil !== null && account.lockedUntil > now) {
		const seconds = Math.ceil((account.lockedUntil - now) / 1000);
		return { ok: false, status: 429, message: `Too many failed attempts. Try again in ${seconds}s.` };
	}
	if (!(await verifyPassword(password, account.passwordHash))) {
		await repo.registerFailedLogin(env.DB, account, now, MAX_FAILED_LOGINS, LOCKOUT_MS);
		return { ok: false, status: 401, message: 'Incorrect username or password.' };
	}

	await repo.clearFailedLogins(env.DB, account.id);
	return { ok: true, account };
}

// -- token endpoint -----------------------------------------------------------

async function handleToken(request: Request, env: Env): Promise<Response> {
	const form = await readForm(request);
	if (!form) return oauthError('invalid_request', 'Request body must be application/x-www-form-urlencoded.', 400);
	await repo.purgeExpiredOAuth(env.DB, Date.now());

	const client = await authenticateClient(request, env, form);
	if (!client) return invalidClientResponse();

	const grantType = form.get('grant_type');
	if (!grantType) return oauthError('invalid_request', 'grant_type is required.', 400);
	const origin = new URL(request.url).origin;

	if (grantType === 'authorization_code') return await exchangeAuthorizationCode(env, form, client, origin);
	if (grantType === 'refresh_token') return await exchangeRefreshToken(env, form, client, origin);
	return oauthError('unsupported_grant_type', "grant_type must be 'authorization_code' or 'refresh_token'.", 400);
}

async function exchangeAuthorizationCode(
	env: Env,
	form: URLSearchParams,
	client: OAuthClient,
	origin: string,
): Promise<Response> {
	const code = form.get('code') ?? '';
	const redirectUri = form.get('redirect_uri') ?? '';
	const verifier = form.get('code_verifier') ?? '';
	if (!code || !redirectUri || !verifier) {
		return oauthError('invalid_request', 'code, redirect_uri and code_verifier are required.', 400);
	}
	if (!VERIFIER_PATTERN.test(verifier)) {
		return oauthError('invalid_grant', 'code_verifier is malformed.', 400);
	}

	const codeHash = await sha256Hex(code);
	const stored = await repo.getOAuthCode(env.DB, codeHash);
	if (!stored || stored.clientId !== client.id || stored.redirectUri !== redirectUri) {
		return oauthError('invalid_grant', 'The authorization code is invalid.', 400);
	}
	if (stored.expiresAt <= Date.now()) {
		await repo.consumeOAuthCode(env.DB, codeHash);
		return oauthError('invalid_grant', 'The authorization code has expired.', 400);
	}

	const resourceError = checkRequestedResource(origin, form, stored.resource, 'authorization request');
	if (resourceError) return resourceError;

	const computed = await pkceChallenge(verifier);
	if (!safeEqual(computed, stored.codeChallenge)) {
		return oauthError('invalid_grant', 'PKCE verification failed.', 400);
	}
	if (!(await identityStillUsable(env, stored.accountId, stored.keyId))) {
		return oauthError('invalid_grant', 'The authorized API key is no longer usable.', 400);
	}
	if (!(await repo.consumeOAuthCode(env.DB, codeHash))) {
		return oauthError('invalid_grant', 'The authorization code has already been used.', 400);
	}

	return issueTokens(env, {
		clientId: client.id,
		accountId: stored.accountId,
		keyId: stored.keyId,
		resource: stored.resource,
		scope: stored.scope,
	});
}

async function exchangeRefreshToken(
	env: Env,
	form: URLSearchParams,
	client: OAuthClient,
	origin: string,
): Promise<Response> {
	const refreshToken = form.get('refresh_token') ?? '';
	if (!refreshToken) return oauthError('invalid_request', 'refresh_token is required.', 400);

	const tokenHash = await sha256Hex(refreshToken);
	const stored = await repo.getOAuthToken(env.DB, tokenHash);
	if (!stored || stored.tokenType !== 'refresh' || stored.clientId !== client.id) {
		return oauthError('invalid_grant', 'The refresh token is invalid.', 400);
	}
	if (stored.expiresAt <= Date.now()) {
		await repo.deleteOAuthToken(env.DB, tokenHash);
		return oauthError('invalid_grant', 'The refresh token has expired.', 400);
	}

	const resourceError = checkRequestedResource(origin, form, stored.resource, 'original grant');
	if (resourceError) return resourceError;
	if (!(await identityStillUsable(env, stored.accountId, stored.keyId))) {
		return oauthError('invalid_grant', 'The authorized API key is no longer usable.', 400);
	}

	// Refresh tokens rotate: a replayed token has already been deleted.
	if (!(await repo.deleteOAuthToken(env.DB, tokenHash))) {
		return oauthError('invalid_grant', 'The refresh token has already been used.', 400);
	}

	return issueTokens(env, {
		clientId: stored.clientId,
		accountId: stored.accountId,
		keyId: stored.keyId,
		resource: stored.resource,
		scope: stored.scope,
	});
}

/** RFC 8707: an optional token-request resource must match the granted one. */
function checkRequestedResource(origin: string, form: URLSearchParams, expected: string, label: string): Response | null {
	const resourceParam = form.get('resource');
	if (resourceParam === null) return null;
	const normalized = normalizeResource(origin, resourceParam);
	if (normalized === null || normalized !== expected) {
		return oauthError('invalid_target', `resource does not match the ${label}.`, 400);
	}
	return null;
}

async function issueTokens(
	env: Env,
	input: { clientId: string; accountId: string; keyId: string; resource: string; scope: string },
): Promise<Response> {
	const now = Date.now();
	const accessToken = 'muse_oat_' + randomToken(32);
	const refreshToken = 'muse_ort_' + randomToken(32);

	await repo.createOAuthToken(env.DB, {
		tokenHash: await sha256Hex(accessToken),
		tokenType: 'access',
		...input,
		createdAt: now,
		expiresAt: now + ACCESS_TOKEN_TTL_SECONDS * 1000,
	});
	await repo.createOAuthToken(env.DB, {
		tokenHash: await sha256Hex(refreshToken),
		tokenType: 'refresh',
		...input,
		createdAt: now,
		expiresAt: now + REFRESH_TOKEN_TTL_SECONDS * 1000,
	});

	return jsonResponse({
		access_token: accessToken,
		token_type: 'Bearer',
		expires_in: ACCESS_TOKEN_TTL_SECONDS,
		refresh_token: refreshToken,
		scope: input.scope,
	});
}

async function identityStillUsable(env: Env, accountId: string, keyId: string): Promise<boolean> {
	const now = Date.now();
	const [key, account] = await Promise.all([repo.getApiKey(env.DB, keyId), repo.getAccountById(env.DB, accountId)]);
	if (!key || !account) return false;
	if (key.accountId !== accountId) return false;
	if (account.disabledAt !== null) return false;
	return isKeyUsable(key, now);
}

async function authenticateClient(request: Request, env: Env, form: URLSearchParams): Promise<OAuthClient | null> {
	const credentials = readClientCredentials(request, form);
	if (!credentials) return null;
	const client = await repo.getOAuthClient(env.DB, credentials.id);
	if (!client) return null;

	if (client.tokenEndpointAuthMethod === 'none') {
		return credentials.method === 'post' && credentials.secret.length === 0 ? client : null;
	}
	if (client.tokenEndpointAuthMethod === 'client_secret_basic' && credentials.method !== 'basic') return null;
	if (client.tokenEndpointAuthMethod === 'client_secret_post' && credentials.method !== 'post') return null;
	if (!credentials.secret || !client.clientSecretHash) return null;

	const presented = await sha256Hex(credentials.secret);
	return safeEqual(presented, client.clientSecretHash) ? client : null;
}

function readClientCredentials(
	request: Request,
	form: URLSearchParams,
): { id: string; secret: string; method: 'basic' | 'post' } | null {
	const header = request.headers.get('authorization');
	if (header) {
		if (!/^basic\s+/i.test(header)) return null;
		const basic = parseBasicAuth(header);
		return basic ? { ...basic, method: 'basic' } : null;
	}
	return {
		id: form.get('client_id') ?? '',
		secret: form.get('client_secret') ?? '',
		method: 'post',
	};
}

function parseBasicAuth(header: string): { id: string; secret: string } | null {
	const encoded = header.replace(/^basic\s+/i, '').trim();
	let decoded: string;
	try {
		decoded = atob(encoded);
	} catch {
		return null;
	}
	const colon = decoded.indexOf(':');
	if (colon === -1) return null;
	const decodePart = (value: string): string => {
		try {
			return decodeURIComponent(value.replace(/\+/g, ' '));
		} catch {
			return value;
		}
	};
	return { id: decodePart(decoded.slice(0, colon)), secret: decodePart(decoded.slice(colon + 1)) };
}

// -- revocation endpoint ------------------------------------------------------

async function handleRevoke(request: Request, env: Env): Promise<Response> {
	const form = await readForm(request);
	if (!form) return oauthError('invalid_request', 'Request body must be application/x-www-form-urlencoded.', 400);
	await repo.purgeExpiredOAuth(env.DB, Date.now());
	const client = await authenticateClient(request, env, form);
	if (!client) return invalidClientResponse();

	const token = form.get('token');
	if (token) {
		const hash = await sha256Hex(token);
		const stored = await repo.getOAuthToken(env.DB, hash);
		// Unknown tokens and other clients' tokens are ignored, not reported.
		if (stored && stored.clientId === client.id) await repo.deleteOAuthToken(env.DB, hash);
	}
	return new Response(null, { status: 200, headers: { 'cache-control': 'no-store' } });
}

// -- helpers ------------------------------------------------------------------

function isRecord(value: unknown): value is Record<string, unknown> {
	return value !== null && typeof value === 'object' && !Array.isArray(value);
}

async function readForm(request: Request): Promise<URLSearchParams | null> {
	const type = (request.headers.get('content-type') ?? '').toLowerCase();
	if (type && !type.includes('application/x-www-form-urlencoded')) return null;
	const bytes = await request.arrayBuffer();
	if (bytes.byteLength > MAX_FORM_BYTES) return null;
	return new URLSearchParams(new TextDecoder().decode(bytes));
}

async function pkceChallenge(verifier: string): Promise<string> {
	const digest = await crypto.subtle.digest('SHA-256', encoder.encode(verifier));
	return bytesToBase64Url(new Uint8Array(digest));
}

function safeEqual(a: string, b: string): boolean {
	const left = encoder.encode(a);
	const right = encoder.encode(b);
	if (left.length !== right.length) return false;
	return timingSafeEqual(left, right);
}

function jsonResponse(data: unknown, status = 200, extraHeaders: Record<string, string> = {}): Response {
	return new Response(JSON.stringify(data), {
		status,
		headers: {
			'content-type': 'application/json; charset=utf-8',
			'cache-control': 'no-store',
			...extraHeaders,
		},
	});
}

function oauthError(error: string, description: string, status = 400): Response {
	return jsonResponse({ error, error_description: description }, status);
}

function invalidClientResponse(): Response {
	return new Response(JSON.stringify({ error: 'invalid_client', error_description: 'Client authentication failed.' }), {
		status: 401,
		headers: {
			'content-type': 'application/json; charset=utf-8',
			'cache-control': 'no-store',
			'www-authenticate': 'Basic realm="muse-proxy"',
		},
	});
}

function oauthRedirect(
	origin: string,
	redirectUri: string,
	params: Record<string, string>,
	extraHeaders: Record<string, string> = {},
): Response {
	const target = new URL(redirectUri);
	target.searchParams.set('iss', origin);
	for (const [name, value] of Object.entries(params)) target.searchParams.set(name, value);
	return new Response(null, {
		status: 302,
		headers: { location: target.toString(), 'cache-control': 'no-store', ...extraHeaders },
	});
}

function redirectWithError(
	origin: string,
	redirectUri: string,
	error: string,
	description: string,
	state: string | null,
	extraHeaders: Record<string, string> = {},
): Response {
	return oauthRedirect(
		origin,
		redirectUri,
		{ error, error_description: description, ...(state === null ? {} : { state }) },
		extraHeaders,
	);
}

function oauthTxnCookie(token: string): string {
	return `${OAUTH_TXN_COOKIE}=${token}; HttpOnly; Secure; SameSite=Lax; Path=/oauth/authorize; Max-Age=${Math.floor(TXN_TTL_MS / 1000)}`;
}

function clearOAuthTxnCookie(): string {
	return `${OAUTH_TXN_COOKIE}=; HttpOnly; Secure; SameSite=Lax; Path=/oauth/authorize; Max-Age=0`;
}

function methodNotAllowed(allow: string): Response {
	return new Response(null, {
		status: 405,
		headers: { allow, 'cache-control': 'no-store' },
	});
}
