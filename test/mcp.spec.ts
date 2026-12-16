import { env, SELF } from 'cloudflare:test';
import { beforeEach, describe, expect, it } from 'vitest';

import { emitNotice } from '../src/agent/notices';
import { adminOk, seedGateway, signUp, url, type SeededGateway } from './helpers';

const ACCEPT = 'application/json, text/event-stream';
const MODERN = '2026-07-28';

const META = {
	'io.modelcontextprotocol/protocolVersion': MODERN,
	'io.modelcontextprotocol/clientCapabilities': {},
	'io.modelcontextprotocol/clientInfo': { name: 'mcp-spec', version: '0.0.0' },
};

interface RpcError {
	code: number;
	message: string;
	data?: { supported?: string[]; requested?: string };
}

interface RpcBody {
	id: string | number | null;
	result?: Record<string, unknown>;
	error?: RpcError;
}

interface ToolResult {
	content: Array<{ type: string; text: string }>;
	structuredContent?: Record<string, unknown>;
	isError?: boolean;
	resultType?: string;
}

let seed: SeededGateway;

beforeEach(async () => {
	seed = await seedGateway();
});

function mcpPost(
	payload: unknown,
	init: { token?: string | null; headers?: Record<string, string> } = {},
): Promise<Response> {
	const headers: Record<string, string> = {
		accept: ACCEPT,
		'content-type': 'application/json',
		...(init.headers ?? {}),
	};
	// `token: null` means deliberately anonymous; omitting it means the seeded key.
	const token = init.token === undefined ? seed.token : init.token;
	if (token) headers.authorization = `Bearer ${token}`;

	return SELF.fetch(url('/api/mcp'), { method: 'POST', headers, body: JSON.stringify(payload) });
}

/** A request from a 2025-era client: `initialize` negotiated the session. */
function legacy(id: number | string, method: string, params?: Record<string, unknown>): Promise<Response> {
	return mcpPost({ jsonrpc: '2.0', id, method, ...(params ? { params } : {}) });
}

/** A modern request, with the headers the body fields are mirrored into. */
function modern(
	id: number | string,
	method: string,
	params: Record<string, unknown> = {},
	init: { token?: string | null; headers?: Record<string, string>; omit?: string[] } = {},
): Promise<Response> {
	const name = typeof params.name === 'string' ? params.name : undefined;
	const headers: Record<string, string> = {
		'mcp-protocol-version': MODERN,
		'mcp-method': method,
		...(name ? { 'mcp-name': name } : {}),
		...(init.headers ?? {}),
	};
	for (const omit of init.omit ?? []) delete headers[omit.toLowerCase()];

	return mcpPost(
		{ jsonrpc: '2.0', id, method, params: { ...params, _meta: META } },
		{ token: init.token, headers },
	);
}

async function rpcBody(response: Response): Promise<RpcBody> {
	return (await response.json()) as RpcBody;
}

async function toolCall(
	id: number | string,
	name: string,
	args: Record<string, unknown>,
	init: { token?: string | null } = {},
): Promise<ToolResult> {
	const response = await modern(id, 'tools/call', { name, arguments: args }, init);
	expect(response.status).toBe(200);
	const body = await rpcBody(response);
	expect(body.error).toBeUndefined();
	return body.result as ToolResult;
}

describe('mcp transport', () => {
	it('refuses an anonymous request with a Bearer challenge', async () => {
		const response = await mcpPost(
			{ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } },
			{ token: null },
		);

		expect(response.status).toBe(401);
		expect(response.headers.get('www-authenticate')).toContain('Bearer');
		expect(((await response.json()) as { error: { code: string } }).error.code).toBe('unauthenticated');
	});

	it('refuses a key that does not exist', async () => {
		const response = await mcpPost(
			{ jsonrpc: '2.0', id: 1, method: 'tools/list' },
			{ token: 'muse_' + 'z'.repeat(40) },
		);
		expect(response.status).toBe(401);
	});

	it('answers 405 for GET and DELETE, because there is no stream or session', async () => {
		for (const method of ['GET', 'DELETE']) {
			const response = await SELF.fetch(url('/api/mcp'), {
				method,
				headers: { authorization: `Bearer ${seed.token}` },
			});
			expect(response.status).toBe(405);
			expect(response.headers.get('allow')).toBe('POST');
		}
	});

	it('accepts a notification with an empty 202', async () => {
		const response = await mcpPost(
			{ jsonrpc: '2.0', method: 'notifications/initialized', params: { protocolVersion: '2025-06-18' } },
			{ headers: { 'mcp-protocol-version': '2025-06-18' } },
		);
		expect(response.status).toBe(202);
		expect(await response.text()).toBe('');
	});

	it('rejects a disallowed browser Origin', async () => {
		const response = await mcpPost(
			{ jsonrpc: '2.0', id: 1, method: 'tools/list' },
			{ headers: { origin: 'https://evil.example' } },
		);
		expect(response.status).toBe(403);
	});

	it('answers a batch with notifications and a request as 200, not 202', async () => {
		const response = await mcpPost([
			{ jsonrpc: '2.0', method: 'notifications/initialized' },
			{ jsonrpc: '2.0', id: 1, method: 'tools/list' },
		]);
		expect(response.status).toBe(200);
		const body = (await response.json()) as RpcBody[];
		expect(Array.isArray(body)).toBe(true);
		expect(body).toHaveLength(1);
	});

	it('rejects malformed JSON with a parse error', async () => {
		const response = await SELF.fetch(url('/api/mcp'), {
			method: 'POST',
			headers: { authorization: `Bearer ${seed.token}`, 'content-type': 'application/json' },
			body: '{',
		});
		expect(response.status).toBe(400);
		expect(((await response.json()) as RpcBody).error?.code).toBe(-32700);
	});
});

describe('legacy era', () => {
	it('answers the initialize handshake and keeps tools available', async () => {
		const response = await legacy(1, 'initialize', {
			protocolVersion: '2025-06-18',
			capabilities: {},
			clientInfo: { name: 'legacy', version: '1.0.0' },
		});
		expect(response.status).toBe(200);

		const initialized = (await rpcBody(response)).result as {
			protocolVersion: string;
			capabilities: { tools: unknown };
			serverInfo: { name: string };
			instructions: string;
		};
		expect(initialized.protocolVersion).toBe('2025-06-18');
		expect(initialized.capabilities.tools).toBeDefined();
		expect(initialized.serverInfo.name).toBe('muse-proxy');
		expect(initialized.instructions).toContain('muse_catalog');

		const listed = await legacy(2, 'tools/list');
		const result = (await rpcBody(listed)).result as { tools: Array<{ name: string }>; resultType?: string };
		expect(result.resultType).toBeUndefined();
		expect(result.tools.map((tool) => tool.name)).toContain('caldav_request');
	});

	it('still answers ping', async () => {
		const response = await legacy(3, 'ping');
		expect(response.status).toBe(200);
		expect((await rpcBody(response)).result).toEqual({});
	});
});

describe('modern era', () => {
	it('serves tools/list as a cacheable, complete result', async () => {
		const response = await modern(10, 'tools/list');
		expect(response.status).toBe(200);

		const result = (await rpcBody(response)).result as {
			resultType: string;
			tools: Array<{ name: string; inputSchema: { type: string } }>;
			ttlMs: number;
			cacheScope: string;
			_meta: Record<string, { name: string }>;
		};
		expect(result.resultType).toBe('complete');
		expect(result.ttlMs).toBeGreaterThan(0);
		expect(result.cacheScope).toBe('private');
		expect(result._meta['io.modelcontextprotocol/serverInfo'].name).toBe('muse-proxy');
		expect(result.tools.map((tool) => tool.name)).toEqual([
			'muse_catalog',
			'muse_notices',
			'muse_ack_notices',
			'caldav_request',
			'caldav_list_events',
			'caldav_get_object',
			'caldav_put_object',
			'caldav_delete_object',
			'mail_list_mailboxes',
			'mail_list_messages',
			'mail_get_message',
			'mail_update_message',
			'mail_delete_message',
		]);
		expect(result.tools.every((tool) => tool.inputSchema.type === 'object')).toBe(true);
	});

	it('implements server/discover', async () => {
		const response = await modern('discover-1', 'server/discover');
		const result = (await rpcBody(response)).result as {
			resultType: string;
			supportedVersions: string[];
			capabilities: { tools: unknown };
			instructions: string;
		};
		expect(result.resultType).toBe('complete');
		expect(result.supportedVersions).toContain(MODERN);
		expect(result.supportedVersions).toContain('2025-11-25');
		expect(result.capabilities.tools).toBeDefined();
		expect(result.instructions.length).toBeGreaterThan(0);
	});

	it('rejects a missing mirrored method header', async () => {
		const response = await modern(11, 'tools/list', {}, { omit: ['mcp-method'] });
		expect(response.status).toBe(400);
		const body = await rpcBody(response);
		expect(body.error?.code).toBe(-32020);
		expect(body.error?.message).toContain('Mcp-Method');
	});

	it('rejects a missing Mcp-Name on tools/call', async () => {
		const response = await modern(12, 'tools/call', { name: 'muse_catalog', arguments: {} }, { omit: ['mcp-name'] });
		expect(response.status).toBe(400);
		expect((await rpcBody(response)).error?.code).toBe(-32020);
	});

	it('rejects a version declared differently in header and _meta', async () => {
		const response = await mcpPost(
			{ jsonrpc: '2.0', id: 13, method: 'tools/list', params: { _meta: { ...META, 'io.modelcontextprotocol/protocolVersion': '2025-11-25' } } },
			{ headers: { 'mcp-protocol-version': MODERN, 'mcp-method': 'tools/list' } },
		);
		expect(response.status).toBe(400);
		expect((await rpcBody(response)).error?.code).toBe(-32020);
	});

	it('lists the versions it supports when the requested one is unknown', async () => {
		const response = await modern('v', 'tools/list', {}, { headers: { 'mcp-protocol-version': '1900-01-01' } });
		expect(response.status).toBe(400);

		const body = await rpcBody(response);
		expect(body.error?.code).toBe(-32022);
		expect(body.error?.data?.supported).toContain(MODERN);
		expect(body.error?.data?.requested).toBe('1900-01-01');
	});

	it('answers 404 for an RPC it does not implement', async () => {
		const response = await modern(14, 'prompts/list');
		expect(response.status).toBe(404);
		expect((await rpcBody(response)).error?.code).toBe(-32601);
	});

	it('reports an unknown tool as an invalid-params error, not a failure', async () => {
		const response = await modern(15, 'tools/call', { name: 'does_not_exist', arguments: {} });
		expect(response.status).toBe(200);
		expect((await rpcBody(response)).error?.code).toBe(-32602);
	});
});

describe('tools', () => {
	it('reports the catalog with the effective access of each resource', async () => {
		const result = await toolCall(20, 'muse_catalog', {});
		expect(result.resultType).toBe('complete');
		expect(result.isError).toBeUndefined();

		const data = result.structuredContent as {
			data: {
				connections: Array<{
					id: string;
					resources: Array<{ resourceKey: string; access: string }>;
				}>;
			};
		};
		const connection = data.data.connections.find((entry) => entry.id === seed.connectionId);
		expect(connection).toBeDefined();
		const access = Object.fromEntries(
			(connection?.resources ?? []).map((resource) => [resource.resourceKey, resource.access]),
		);
		// The key asked for write on both; the connection ceiling caps one at read.
		expect(access['calendars/alice/work']).toBe('read');
		expect(access['addressbooks/alice/people']).toBe('write');
	});

	it('passes an OPTIONS plan through with the local Access header', async () => {
		const result = await toolCall(21, 'caldav_request', {
			connectionId: seed.connectionId,
			method: 'OPTIONS',
			path: 'calendars/alice/work/',
		});

		expect(result.isError).toBeUndefined();
		const structured = result.structuredContent as { status: number; headers: Record<string, string> };
		expect(structured.status).toBe(204);
		expect(structured.headers.allow).toContain('PROPFIND');
		expect(structured.headers.allow).not.toContain('PUT');
		expect(structured.headers['x-muse-access']).toBe('read');
	});

	it('surfaces the guided 403 when a tool needs more access than the key has', async () => {
		const result = await toolCall(22, 'caldav_delete_object', {
			connectionId: seed.connectionId,
			path: 'calendars/alice/work/',
		});

		expect(result.isError).toBe(true);
		const error = JSON.parse(result.content[0]!.text) as {
			error: { code: string; details: { required: string; effective: string; permittedResources: string[] } };
		};
		expect(error.error.code).toBe('insufficient_access');
		expect(error.error.details.required).toBe('write');
		expect(error.error.details.effective).toBe('read');
		// `permittedResources` answers "where could this write have gone instead?",
		// so it names the writable address book, not the read-only calendar.
		expect(error.error.details.permittedResources).toContain('addressbooks/alice/people');
		expect(error.error.details.permittedResources).not.toContain('calendars/alice/work');
	});

	it('reports a missing argument as a correctable tool error', async () => {
		const result = await toolCall(23, 'caldav_get_object', { path: 'calendars/alice/work/x.ics' });
		expect(result.isError).toBe(true);
		expect(result.content[0]!.text).toContain('connectionId');
	});

	it('reads and acknowledges notices', async () => {
		await emitNotice(
			env.DB,
			{
				accountId: seed.accountId,
				kind: 'grant_downgraded',
				severity: 'warning',
				title: 'Access to Work was reduced',
				body: 'The connection owner lowered the ceiling.',
				connectionId: seed.connectionId,
				resourceKey: 'calendars/alice/work',
			},
			{ kind: 'connection', connectionId: seed.connectionId, resourceKey: 'calendars/alice/work' },
		);

		const pending = await toolCall(24, 'muse_notices', {});
		const notices = (pending.structuredContent as { data: { pending: number; notices: Array<{ id: string }> } }).data;
		expect(notices.pending).toBe(1);
		expect(notices.notices[0]?.id).toBeTruthy();

		const ack = await toolCall(25, 'muse_ack_notices', { ids: [notices.notices[0]!.id] });
		expect((ack.structuredContent as { data: { acknowledged: number; pending: number } }).data.pending).toBe(0);
	});

	it('lists mailboxes through the mail tool surface', async () => {
		const { cookie } = await signUp('bob');
		const created = await adminOk<{
			data: { mailbox: { address: string; connectionId: string; resourceId: string } };
		}>(cookie, '/api/admin/mail/mailboxes', { method: 'POST', body: { address: 'mcp@mail.test' } });
		const mailbox = created.data.mailbox;

		await adminOk(cookie, `/api/admin/connections/${mailbox.connectionId}/resources/${mailbox.resourceId}`, {
			method: 'PATCH',
			body: { maxAccess: 'read' },
		});
		const key = await adminOk<{ data: { token: string } }>(cookie, '/api/admin/keys', {
			method: 'POST',
			body: {
				name: 'mcp',
				grants: [{ connectionId: mailbox.connectionId, resourceKey: mailbox.address, maxAccess: 'read' }],
			},
		});

		const listed = await toolCall(
			26,
			'mail_list_mailboxes',
			{ connectionId: mailbox.connectionId },
			{ token: key.data.token },
		);
		expect(listed.isError).toBeUndefined();

		const mailboxes = (listed.structuredContent as {
			data: { mailboxes: Array<{ address: string; maxAccess: string }> };
		}).data.mailboxes;
		expect(mailboxes).toHaveLength(1);
		expect(mailboxes[0]?.address).toBe('mcp@mail.test');
		expect(mailboxes[0]?.maxAccess).toBe('read');

		const messages = await toolCall(
			27,
			'mail_list_messages',
			{ connectionId: mailbox.connectionId, address: mailbox.address, limit: 5 },
			{ token: key.data.token },
		);
		expect((messages.structuredContent as { data: { messages: unknown[] } }).data.messages).toEqual([]);
	});
});
