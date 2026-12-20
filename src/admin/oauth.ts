/**
 * OAuth grant management.
 *
 * One grant is a client acting as one API key for one resource and scope. The
 * console can list active grants and revoke one; revoking deletes its access
 * and refresh tokens plus any pending authorization codes for the same grant.
 */

import { Hono } from 'hono';

import { requireSameOrigin, requireSession, type AppBindings } from '../auth/middleware';
import * as repo from '../db/repo';
import { json } from '../lib/http';
import { readJson, requiredString } from '../lib/validate';

export const oauthRoutes = new Hono<AppBindings>();

oauthRoutes.use('*', requireSession, requireSameOrigin);

oauthRoutes.get('/', async (c) => {
	const accountId = c.get('session').account.id;
	const now = Date.now();
	await repo.purgeExpiredOAuth(c.env.DB, now);
	const grants = await repo.listOAuthGrantsForAccount(c.env.DB, accountId, now);
	return json({ ok: true, data: { grants } });
});

oauthRoutes.delete('/grants', async (c) => {
	const accountId = c.get('session').account.id;
	const body = await readJson(c.req.raw);
	const grant = {
		clientId: requiredString(body, 'clientId', { max: 200 }),
		keyId: requiredString(body, 'keyId', { max: 100 }),
		resource: requiredString(body, 'resource', { max: 2048 }),
		scope: requiredString(body, 'scope', { max: 200 }),
	};
	const revoked = await repo.revokeOAuthGrant(c.env.DB, accountId, grant);
	return json({ ok: true, data: { revoked } });
});
