/**
 * The MCP tool surface.
 *
 * A tool is a thin, typed shell over the agent API: it builds the same request
 * an HTTP agent would send and hands it to `handleAgentRequest` in-process.
 * That is deliberate. The two-layer permission intersection, the guided 403,
 * `X-Muse-*` versioning and the notice bookkeeping all live in one place, and an
 * MCP call cannot bypass them by speaking a different protocol.
 *
 * Consequently the tool list is a convenience, not a capability: every tool is
 * still refused for a key that was not granted the underlying resource.
 */

import { handleAgentRequest } from '../agent/router';
import { HttpError } from '../lib/http';

export interface ToolContent {
	type: 'text';
	text: string;
}

export interface ToolExecutionResult {
	content: ToolContent[];
	structuredContent?: unknown;
	isError?: boolean;
}

export interface ToolCallContext {
	env: Env;
	ctx: ExecutionContext;
	/** The MCP request; its Bearer token is reused for the internal API call. */
	request: Request;
}

type JsonSchema = Record<string, unknown>;

export interface ToolDefinition {
	name: string;
	title: string;
	description: string;
	inputSchema: JsonSchema;
	annotations: Record<string, unknown>;
	run(args: Record<string, unknown>, call: ToolCallContext): Promise<ToolExecutionResult>;
}

// -- argument validation ------------------------------------------------------
//
// Tool arguments are untrusted input. A bad argument is a tool execution error
// (reported with `isError: true`), not a protocol error, because a model can fix
// it; the HTTP status of the MCP exchange stays 200.

function requireString(args: Record<string, unknown>, field: string, options: { trim?: boolean; max?: number } = {}): string {
	const raw = args[field];
	if (typeof raw !== 'string') {
		throw new HttpError(400, 'invalid_request', `'${field}' is required and must be a string.`);
	}
	const value = options.trim === false ? raw : raw.trim();
	if (value.length === 0) {
		throw new HttpError(400, 'invalid_request', `'${field}' is required and must not be empty.`);
	}
	if (options.max !== undefined && value.length > options.max) {
		throw new HttpError(400, 'invalid_request', `'${field}' must be at most ${options.max} characters.`);
	}
	return value;
}

function optionalString(args: Record<string, unknown>, field: string, max = 4096): string | undefined {
	const raw = args[field];
	if (raw === undefined || raw === null || raw === '') return undefined;
	if (typeof raw !== 'string') {
		throw new HttpError(400, 'invalid_request', `'${field}' must be a string.`);
	}
	if (raw.length > max) {
		throw new HttpError(400, 'invalid_request', `'${field}' must be at most ${max} characters.`);
	}
	return raw;
}

function optionalBoolean(args: Record<string, unknown>, field: string): boolean | undefined {
	const raw = args[field];
	if (raw === undefined || raw === null) return undefined;
	if (typeof raw !== 'boolean') {
		throw new HttpError(400, 'invalid_request', `'${field}' must be a boolean.`);
	}
	return raw;
}

function optionalInt(
	args: Record<string, unknown>,
	field: string,
	options: { min: number; max: number },
): number | undefined {
	const raw = args[field];
	if (raw === undefined || raw === null) return undefined;
	if (typeof raw !== 'number' || !Number.isInteger(raw)) {
		throw new HttpError(400, 'invalid_request', `'${field}' must be an integer.`);
	}
	if (raw < options.min || raw > options.max) {
		throw new HttpError(400, 'invalid_request', `'${field}' must be between ${options.min} and ${options.max}.`);
	}
	return raw;
}

// -- internal dispatch --------------------------------------------------------

interface AgentCallInit {
	method?: string;
	body?: string;
	contentType?: string;
	headers?: Record<string, string | undefined>;
}

/**
 * Call the agent API in-process.
 *
 * The URL is built on the MCP request's own origin, but no network hop happens:
 * `handleAgentRequest` is invoked directly, so the inner request never leaves
 * the isolate and cannot be addressed by anything but this function.
 */
async function callAgent(call: ToolCallContext, path: string, init: AgentCallInit = {}): Promise<Response> {
	const url = new URL(`/api/agent${path}`, call.request.url);
	const headers = new Headers();
	const authorization = call.request.headers.get('authorization');
	if (authorization) headers.set('authorization', authorization);
	if (init.body !== undefined) headers.set('content-type', init.contentType ?? 'application/json');
	for (const [name, value] of Object.entries(init.headers ?? {})) {
		if (value !== undefined) headers.set(name, value);
	}

	const inner = new Request(url.toString(), {
		method: init.method ?? 'GET',
		headers,
		body: init.body,
		// A DAV 3xx is rewritten into gateway coordinates and handed back; the
		// tool reports it rather than silently re-issuing the request.
		redirect: 'manual',
	});
	return handleAgentRequest(inner, call.env, call.ctx);
}

/** Headers worth showing an agent; upstream cookies and hop-by-hop are not. */
const REPORTED_HEADERS = [
	'allow',
	'dav',
	'etag',
	'last-modified',
	'location',
	'x-muse-access',
	'x-muse-resource',
	'x-muse-api-version',
	'x-muse-notices',
];

function reportedHeaders(headers: Headers): Record<string, string> {
	const out: Record<string, string> = {};
	for (const name of REPORTED_HEADERS) {
		const value = headers.get(name);
		if (value !== null) out[name] = value;
	}
	return out;
}

async function toToolResult(response: Response): Promise<ToolExecutionResult> {
	const status = response.status;
	const isError = status >= 400;
	const contentType = response.headers.get('content-type') ?? '';

	if (contentType.includes('json')) {
		const text = await response.text();
		let structured: unknown;
		try {
			structured = JSON.parse(text) as unknown;
		} catch {
			structured = undefined;
		}
		return {
			content: [{ type: 'text', text: text || `HTTP ${status}` }],
			...(structured === undefined ? {} : { structuredContent: structured }),
			...(isError ? { isError: true } : {}),
		};
	}

	const body = await response.text();
	const headers = reportedHeaders(response.headers);
	const heading = `HTTP ${status}${response.statusText ? ` ${response.statusText}` : ''}`;
	const text = body.length > 0 && !isError ? body : [heading, ...Object.entries(headers).map(([name, value]) => `${name}: ${value}`)].join('\n');

	return {
		content: [{ type: 'text', text }],
		structuredContent: { status, statusText: response.statusText, headers, body },
		...(isError ? { isError: true } : {}),
	};
}

// -- CalDAV helpers -----------------------------------------------------------

/** A path inside a DAV connection: never a URL, never a query string. */
function davPath(args: Record<string, unknown>, field = 'path'): string {
	const raw = requireString(args, field);
	if (/[?#]/.test(raw)) {
		throw new HttpError(400, 'invalid_request', `'${field}' must be a DAV path, not a URL or query.`);
	}
	const path = raw.replace(/^\/+/, '');
	if (path.length === 0) {
		throw new HttpError(
			400,
			'invalid_request',
			`'${field}' must address something inside the connection, for example 'calendars/alice/work/'.`,
		);
	}
	return path;
}

function davMount(connectionId: string, path: string): string {
	return `/caldav/${encodeURIComponent(connectionId)}/${path}`;
}

/** RFC 5545 UTC date-time, as a calendar-query `time-range` requires. */
function iCalUtc(args: Record<string, unknown>, field: string): string | undefined {
	const raw = optionalString(args, field, 64);
	if (raw === undefined) return undefined;
	const timestamp = Date.parse(raw);
	if (!Number.isFinite(timestamp)) {
		throw new HttpError(400, 'invalid_request', `'${field}' must be an ISO 8601 date or date-time.`);
	}
	return new Date(timestamp).toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z');
}

function escapeXmlAttribute(value: string): string {
	return value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function calendarQuery(start?: string, end?: string): string {
	const range =
		start === undefined && end === undefined
			? ''
			: `<C:time-range${start ? ` start="${escapeXmlAttribute(start)}"` : ''}${end ? ` end="${escapeXmlAttribute(end)}"` : ''}/>`;
	return (
		'<?xml version="1.0" encoding="utf-8"?>' +
		'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">' +
		'<D:prop><D:getetag/><C:calendar-data/></D:prop>' +
		'<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">' +
		range +
		'</C:comp-filter></C:comp-filter></C:filter>' +
		'</C:calendar-query>'
	);
}

const DAV_METHODS = [
	'GET',
	'HEAD',
	'OPTIONS',
	'PROPFIND',
	'REPORT',
	'PUT',
	'POST',
	'DELETE',
	'MKCOL',
	'MKCALENDAR',
	'PROPPATCH',
	'MOVE',
	'COPY',
	'LOCK',
	'UNLOCK',
] as const;

// -- schemas ------------------------------------------------------------------

const CONNECTION_ID: JsonSchema = {
	type: 'string',
	minLength: 1,
	description: 'Connection id from muse_catalog (connections[].id).',
};

const CALDAV_PATH: JsonSchema = {
	type: 'string',
	minLength: 1,
	description: "Path inside the DAV server, for example 'calendars/alice/work/' or 'calendars/alice/work/event.ics'.",
};

const MAIL_ADDRESS: JsonSchema = {
	type: 'string',
	minLength: 1,
	description: "Mailbox address, for example 'notes@example.com'.",
};

function objectSchema(properties: Record<string, JsonSchema>, required: string[]): JsonSchema {
	return { type: 'object', properties, required, additionalProperties: false };
}

function readOnly(): Record<string, unknown> {
	return { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true };
}

function openWorld(): Record<string, unknown> {
	return { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true };
}

// -- tools --------------------------------------------------------------------

export const TOOLS: readonly ToolDefinition[] = [
	{
		name: 'muse_catalog',
		title: 'Service catalog',
		description:
			'Start here. Lists the connections this API key can reach, each resource key with your effective access, and any pending notices. Everything else takes a connectionId from this response.',
		inputSchema: objectSchema({}, []),
		annotations: readOnly(),
		async run(_args, call) {
			return toToolResult(await callAgent(call, ''));
		},
	},
	{
		name: 'muse_notices',
		title: 'Pending notices',
		description:
			'Changes the account owner made that affect you: reduced access, rotated credentials, deleted connections, an API version change. Read these and report anything work-affecting to the human you act for.',
		inputSchema: objectSchema({}, []),
		annotations: readOnly(),
		async run(_args, call) {
			return toToolResult(await callAgent(call, '/notices'));
		},
	},
	{
		name: 'muse_ack_notices',
		title: 'Acknowledge notices',
		description: 'Mark notices as read once you have reported them. Unknown ids are ignored.',
		inputSchema: objectSchema(
			{
				ids: {
					type: 'array',
					items: { type: 'string' },
					minItems: 1,
					maxItems: 200,
					description: 'Notice ids from muse_notices.',
				},
			},
			['ids'],
		),
		annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
		async run(args, call) {
			if (!Array.isArray(args.ids) || args.ids.some((id) => typeof id !== 'string')) {
				throw new HttpError(400, 'invalid_request', "'ids' must be an array of notice ids.");
			}
			return toToolResult(
				await callAgent(call, '/notices/ack', {
					method: 'POST',
					body: JSON.stringify({ ids: args.ids }),
				}),
			);
		},
	},
	{
		name: 'caldav_request',
		title: 'Raw CalDAV/CardDAV request',
		description:
			'Send any DAV request through the gateway, for operations the dedicated tools do not cover (PROPFIND, PROPPATCH, MKCOL, MOVE, COPY, CardDAV). The gateway authorizes the method, the path, and the Destination of MOVE/COPY, and authorizes every href a REPORT body names.',
		inputSchema: objectSchema(
			{
				connectionId: CONNECTION_ID,
				method: { type: 'string', enum: [...DAV_METHODS] },
				path: CALDAV_PATH,
				body: { type: 'string', description: 'Request body, typically XML for PROPFIND/REPORT/PROPPATCH.' },
				contentType: { type: 'string', description: 'Content type for the body.' },
				depth: { type: 'string', enum: ['0', '1', 'infinity'], description: 'DAV Depth header.' },
				destination: {
					type: 'string',
					description: 'Absolute upstream URL for MOVE/COPY, inside this connection. Both ends are authorized.',
				},
				ifMatch: { type: 'string', description: 'If-Match etag, to make a write conditional.' },
			},
			['connectionId', 'method', 'path'],
		),
		annotations: openWorld(),
		async run(args, call) {
			const connectionId = requireString(args, 'connectionId');
			const method = requireString(args, 'method').toUpperCase();
			if (!(DAV_METHODS as readonly string[]).includes(method)) {
				throw new HttpError(400, 'invalid_request', `'method' must be one of: ${DAV_METHODS.join(', ')}.`);
			}
			const path = davPath(args);
			const body = optionalString(args, 'body', 16 * 1024 * 1024);
			const contentType = optionalString(args, 'contentType', 200);
			const depth = optionalString(args, 'depth', 20);
			if (depth !== undefined && !['0', '1', 'infinity'].includes(depth)) {
				throw new HttpError(400, 'invalid_request', "'depth' must be 0, 1 or infinity.");
			}

			return toToolResult(
				await callAgent(call, davMount(connectionId, path), {
					method,
					body,
					contentType: contentType ?? 'application/xml; charset=utf-8',
					headers: {
						depth,
						destination: optionalString(args, 'destination', 2048),
						'if-match': optionalString(args, 'ifMatch', 1024),
					},
				}),
			);
		},
	},
	{
		name: 'caldav_list_events',
		title: 'List calendar events',
		description:
			'Run a calendar-query REPORT against one calendar collection and return the events, etags and iCalendar data as the server sends them. Optionally bounded by a time range.',
		inputSchema: objectSchema(
			{
				connectionId: CONNECTION_ID,
				path: { ...CALDAV_PATH, description: "Calendar collection path, for example 'calendars/alice/work/'." },
				start: { type: 'string', description: 'ISO 8601 start of the range (inclusive).' },
				end: { type: 'string', description: 'ISO 8601 end of the range (exclusive).' },
			},
			['connectionId', 'path'],
		),
		annotations: readOnly(),
		async run(args, call) {
			const connectionId = requireString(args, 'connectionId');
			const path = davPath(args);
			const start = iCalUtc(args, 'start');
			const end = iCalUtc(args, 'end');
			if (start !== undefined && end !== undefined && start >= end) {
				throw new HttpError(400, 'invalid_request', "'start' must be before 'end'.");
			}

			return toToolResult(
				await callAgent(call, davMount(connectionId, path), {
					method: 'REPORT',
					body: calendarQuery(start, end),
					contentType: 'application/xml; charset=utf-8',
					headers: { depth: '1' },
				}),
			);
		},
	},
	{
		name: 'caldav_get_object',
		title: 'Read a calendar or contact',
		description: 'GET one resource (an .ics or .vcf) and return its content and etag.',
		inputSchema: objectSchema({ connectionId: CONNECTION_ID, path: CALDAV_PATH }, ['connectionId', 'path']),
		annotations: readOnly(),
		async run(args, call) {
			const connectionId = requireString(args, 'connectionId');
			return toToolResult(await callAgent(call, davMount(connectionId, davPath(args))));
		},
	},
	{
		name: 'caldav_put_object',
		title: 'Create or replace a calendar or contact',
		description:
			'PUT an .ics or .vcf at a path. Supply the etag you last read to make the write conditional; without it an existing resource is overwritten.',
		inputSchema: objectSchema(
			{
				connectionId: CONNECTION_ID,
				path: CALDAV_PATH,
				body: { type: 'string', minLength: 1, description: 'The iCalendar or vCard document.' },
				contentType: {
					type: 'string',
					description: "Defaults to 'text/calendar; charset=utf-8'; use 'text/vcard; charset=utf-8' for contacts.",
				},
				ifMatch: { type: 'string', description: 'If-Match etag from a previous read.' },
			},
			['connectionId', 'path', 'body'],
		),
		annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: true },
		async run(args, call) {
			const connectionId = requireString(args, 'connectionId');
			const path = davPath(args);
			const body = requireString(args, 'body', { trim: false, max: 16 * 1024 * 1024 });
			const contentType = optionalString(args, 'contentType', 200) ?? 'text/calendar; charset=utf-8';

			return toToolResult(
				await callAgent(call, davMount(connectionId, path), {
					method: 'PUT',
					body,
					contentType,
					headers: { 'if-match': optionalString(args, 'ifMatch', 1024) },
				}),
			);
		},
	},
	{
		name: 'caldav_delete_object',
		title: 'Delete a calendar or contact',
		description: 'DELETE one resource. Supply the etag you last read to avoid deleting something that changed since.',
		inputSchema: objectSchema(
			{
				connectionId: CONNECTION_ID,
				path: CALDAV_PATH,
				ifMatch: { type: 'string', description: 'If-Match etag from a previous read.' },
			},
			['connectionId', 'path'],
		),
		annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: true },
		async run(args, call) {
			const connectionId = requireString(args, 'connectionId');
			return toToolResult(
				await callAgent(call, davMount(connectionId, davPath(args)), {
					method: 'DELETE',
					headers: { 'if-match': optionalString(args, 'ifMatch', 1024) },
				}),
			);
		},
	},
	{
		name: 'mail_list_mailboxes',
		title: 'List mailboxes',
		description: 'Lists the mailboxes on this Mail connection that the key may read, with quotas and effective access.',
		inputSchema: objectSchema({ connectionId: CONNECTION_ID }, ['connectionId']),
		annotations: readOnly(),
		async run(args, call) {
			const connectionId = requireString(args, 'connectionId');
			return toToolResult(await callAgent(call, `/mail/${encodeURIComponent(connectionId)}/mailboxes`));
		},
	},
	{
		name: 'mail_list_messages',
		title: 'List messages',
		description:
			'Lists message summaries from one mailbox, newest first. Supports unread/starred filters, a text search, a received-at range, and cursor pagination.',
		inputSchema: objectSchema(
			{
				connectionId: CONNECTION_ID,
				address: MAIL_ADDRESS,
				limit: { type: 'integer', minimum: 1, maximum: 200, description: 'Page size, 50 by default.' },
				unread: { type: 'boolean', description: 'Only unread messages.' },
				starred: { type: 'boolean', description: 'Only starred messages.' },
				search: { type: 'string', maxLength: 200, description: 'Case-insensitive text match.' },
				since: { type: 'string', description: 'ISO 8601 lower bound on receivedAt (inclusive).' },
				before: { type: 'string', description: 'ISO 8601 upper bound on receivedAt (exclusive).' },
				cursor: { type: 'string', description: 'nextCursor from a previous page.' },
				order: { type: 'string', enum: ['asc', 'desc'], description: 'Newest first by default.' },
			},
			['connectionId', 'address'],
		),
		annotations: readOnly(),
		async run(args, call) {
			const connectionId = requireString(args, 'connectionId');
			const address = requireString(args, 'address');
			const query = new URLSearchParams();
			const limit = optionalInt(args, 'limit', { min: 1, max: 200 });
			if (limit !== undefined) query.set('limit', String(limit));
			for (const field of ['unread', 'starred'] as const) {
				const value = optionalBoolean(args, field);
				if (value !== undefined) query.set(field, value ? '1' : '0');
			}
			const search = optionalString(args, 'search', 200);
			if (search !== undefined) query.set('q', search);
			for (const field of ['since', 'before', 'cursor'] as const) {
				const value = optionalString(args, field, 1024);
				if (value !== undefined) query.set(field, value);
			}
			const order = optionalString(args, 'order', 10);
			if (order !== undefined) query.set('order', order === 'asc' ? 'asc' : 'desc');

			const suffix = query.size > 0 ? `?${query.toString()}` : '';
			return toToolResult(
				await callAgent(
					call,
					`/mail/${encodeURIComponent(connectionId)}/mailboxes/${encodeURIComponent(address)}/messages${suffix}`,
				),
			);
		},
	},
	{
		name: 'mail_get_message',
		title: 'Read a message',
		description: 'Returns one message in full: headers, text and HTML bodies, and attachment metadata.',
		inputSchema: objectSchema({ connectionId: CONNECTION_ID, id: { type: 'string', minLength: 1 } }, [
			'connectionId',
			'id',
		]),
		annotations: readOnly(),
		async run(args, call) {
			const connectionId = requireString(args, 'connectionId');
			const id = requireString(args, 'id');
			return toToolResult(await callAgent(call, `/mail/${encodeURIComponent(connectionId)}/messages/${encodeURIComponent(id)}`));
		},
	},
	{
		name: 'mail_update_message',
		title: 'Flag or read-mark a message',
		description: 'Sets isRead and/or isStarred on one message. Provide at least one of them.',
		inputSchema: objectSchema(
			{
				connectionId: CONNECTION_ID,
				id: { type: 'string', minLength: 1 },
				isRead: { type: 'boolean' },
				isStarred: { type: 'boolean' },
			},
			['connectionId', 'id'],
		),
		annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
		async run(args, call) {
			const connectionId = requireString(args, 'connectionId');
			const id = requireString(args, 'id');
			const isRead = optionalBoolean(args, 'isRead');
			const isStarred = optionalBoolean(args, 'isStarred');
			if (isRead === undefined && isStarred === undefined) {
				throw new HttpError(422, 'no_changes', 'Provide isRead and/or isStarred.');
			}
			return toToolResult(
				await callAgent(call, `/mail/${encodeURIComponent(connectionId)}/messages/${encodeURIComponent(id)}`, {
					method: 'PATCH',
					body: JSON.stringify({ isRead, isStarred }),
				}),
			);
		},
	},
	{
		name: 'mail_delete_message',
		title: 'Delete a message',
		description: 'Deletes one message and its attachments. This cannot be undone.',
		inputSchema: objectSchema({ connectionId: CONNECTION_ID, id: { type: 'string', minLength: 1 } }, [
			'connectionId',
			'id',
		]),
		annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
		async run(args, call) {
			const connectionId = requireString(args, 'connectionId');
			const id = requireString(args, 'id');
			return toToolResult(
				await callAgent(call, `/mail/${encodeURIComponent(connectionId)}/messages/${encodeURIComponent(id)}`, {
					method: 'DELETE',
				}),
			);
		},
	},
];

const BY_NAME = new Map(TOOLS.map((tool) => [tool.name, tool]));

export function getTool(name: string): ToolDefinition | undefined {
	return BY_NAME.get(name);
}

/** Definitions only: `run` is not part of the protocol payload. */
export function toolList(): Array<Omit<ToolDefinition, 'run'>> {
	return TOOLS.map(({ name, title, description, inputSchema, annotations }) => ({
		name,
		title,
		description,
		inputSchema,
		annotations,
	}));
}
