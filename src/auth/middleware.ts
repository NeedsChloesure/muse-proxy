/**
 * Authentication middleware.
 *
 * Two disjoint credential types, deliberately never interchangeable:
 *   - `/api/admin/*` accepts ONLY a session cookie (a human in a browser);
 *   - `/api/agent/*` accepts ONLY a Bearer API key (a program).
 * Neither falls back to the other, so a leaked session cannot be used as an
 * agent key and a leaked key cannot administer the account.
 */

import type { Context, MiddlewareHandler } from 'hono';

import { configFrom } from '../config';
import {
	createSession,
	getAccountById,
	getApiKey,
	getApiKeyIdentityByTokenHash,
	getOAuthToken,
	getSessionIdentityByTokenHash,
} from '../db/repo';
import { HttpError, json, problem } from '../lib/http';
import { parseCookies, sessionCookieHeader, SESSION_COOKIE } from '../lib/session';
import { randomToken, sha256Hex } from '../lib/crypto';
import type { AgentIdentity, ApiKey, SessionIdentity } from '../types';

export interface AppBindings {
	Bindings: Env;
	Variables: {
		session: SessionIdentity;
		agent: AgentIdentity;
	};
}

export type AppContext = Context<AppBindings>;

function bearerToken(request: Request): string | null {
	const header = request.headers.get('authorization');
	if (!header) return null;
	const match = /^Bearer\s+(.+)$/i.exec(header.trim());
	return match ? match[1].trim() : null;
}

export function isKeyUsable(key: ApiKey, now: number): boolean {
	// Revocation deletes the row outright, so expiry is the only way a stored
	// key stops being usable.
	return key.expiresAt === null || key.expiresAt > now;
}

/** Resolve a session cookie without throwing; null means the browser must sign in. */
export async function resolveSessionIdentity(env: Env, request: Request): Promise<SessionIdentity | null> {
	const token = parseCookies(request.headers.get('cookie') ?? null)[SESSION_COOKIE];
	if (!token) return null;

	const identity = await getSessionIdentityByTokenHash(env.DB, await sha256Hex(token));
	if (!identity) return null;

	const { session, account } = identity;
	if (session.expiresAt <= Date.now()) return null;
	if (!account || account.disabledAt !== null) return null;
	return { account, session };
}

/** Mint a session for an account and return the Set-Cookie value. */
export async function createSessionCookie(env: Env, accountId: string, userAgent: string | null): Promise<string> {
	const config = configFrom(env);
	const token = randomToken(32);
	const now = Date.now();
	const maxAge = config.sessionTtlDays * 86_400;

	await createSession(env.DB, {
		id: crypto.randomUUID(),
		tokenHash: await sha256Hex(token),
		accountId,
		createdAt: now,
		expiresAt: now + maxAge * 1000,
		userAgent,
	});
	return sessionCookieHeader(token, maxAge);
}

export const requireSession: MiddlewareHandler<AppBindings> = async (c, next) => {
	const token = parseCookies(c.req.header('cookie') ?? null)[SESSION_COOKIE];
	if (!token) throw new HttpError(401, 'unauthenticated', 'Sign in to continue.');

	const identity = await getSessionIdentityByTokenHash(c.env.DB, await sha256Hex(token));
	if (!identity) throw new HttpError(401, 'unauthenticated', 'Session is no longer valid.');

	const { session, account } = identity;
	const now = Date.now();
	if (session.expiresAt <= now) throw new HttpError(401, 'unauthenticated', 'Session has expired.');

	if (!account) throw new HttpError(401, 'unauthenticated', 'Account no longer exists.');
	if (account.disabledAt !== null) throw new HttpError(403, 'account_disabled', 'This account is disabled.');

	c.set('session', { account, session });
	await next();
};

export const requireAdmin: MiddlewareHandler<AppBindings> = async (c, next) => {
	const identity = c.get('session');
	if (!identity) throw new HttpError(401, 'unauthenticated', 'Sign in to continue.');
	if (!identity.account.isAdmin) throw new HttpError(403, 'forbidden', 'Administrator access is required.');
	await next();
};

/**
 * Resolve a Bearer credential. Used wherever an agent request needs identity
 * but the provider handles the request itself (the catalog, the notices
 * endpoints).
 *
 * Both muse_ API keys and OAuth access tokens are accepted. An OAuth token
 * resolves to the API key the user chose when they consented, so it inherits
 * that key's grants, notices and expiry with no second permission model; its
 * audience is checked against the request origin.
 */
export async function resolveAgentIdentity(env: Env, request: Request): Promise<AgentIdentity> {
	const token = bearerToken(request);
	if (!token) {
		throw new HttpError(401, 'unauthenticated', 'Provide an API key as `Authorization: Bearer muse_...`.');
	}

	const tokenHash = await sha256Hex(token);
	const now = Date.now();
	const identity = await getApiKeyIdentityByTokenHash(env.DB, tokenHash);
	if (identity && isKeyUsable(identity.key, now)) {
		const { key, account } = identity;
		if (!account || account.disabledAt !== null) {
			throw new HttpError(403, 'account_disabled', 'The account owning this key is disabled.');
		}
		return { key, account };
	}

	// Not an API key: try an OAuth access token. Refresh tokens are never accepted
	// as bearer credentials.
	const oauth = await getOAuthToken(env.DB, tokenHash);
	if (oauth && oauth.tokenType === 'access' && oauth.expiresAt > now) {
		const [key, account] = await Promise.all([
			getApiKey(env.DB, oauth.keyId),
			getAccountById(env.DB, oauth.accountId),
		]);
		const requestOrigin = new URL(request.url).origin;
		const tokenOrigin = new URL(oauth.resource).origin;
		if (
			key &&
			account &&
			key.accountId === oauth.accountId &&
			isKeyUsable(key, now) &&
			account.disabledAt === null &&
			tokenOrigin === requestOrigin
		) {
			return { key, account };
		}
	}

	// One generic error: distinguishing "no such key" from "expired key" would
	// help an attacker enumerate tokens.
	throw new HttpError(401, 'invalid_key', 'That API key is not valid.');
}

export const requireAgentKey: MiddlewareHandler<AppBindings> = async (c, next) => {
	c.set('agent', await resolveAgentIdentity(c.env, c.req.raw));
	await next();
};

/**
 * CSRF defence in depth. The session cookie is SameSite=Lax, which already
 * blocks cross-site POSTs; this also rejects a mismatched Origin outright.
 * A missing Origin means a non-browser client, which cannot be a CSRF vector
 * because it would have to send the cookie anyway.
 */
export const requireSameOrigin: MiddlewareHandler<AppBindings> = async (c, next) => {
	const method = c.req.method.toUpperCase();
	if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') return next();

	const origin = c.req.header('origin');
	if (origin) {
		const expected = new URL(c.req.url).origin;
		if (origin !== expected) {
			throw new HttpError(403, 'bad_origin', 'Cross-origin requests are not allowed.');
		}
	}
	const fetchSite = c.req.header('sec-fetch-site');
	if (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') {
		throw new HttpError(403, 'bad_origin', 'Cross-site requests are not allowed.');
	}
	await next();
};

export function signupAllowed(env: Env, accountCount: number): boolean {
	// The very first account can always be created, otherwise a deployment with
	// signup disabled could never be bootstrapped.
	if (accountCount === 0) return true;
	return configFrom(env).signupEnabled;
}

export { json, problem };
