/**
 * The MCP endpoint: Streamable HTTP at POST /api/mcp.
 *
 * One endpoint, one credential type. An MCP client authenticates with the same
 * `Authorization: Bearer muse_...` an HTTP agent uses, and every tool call is an
 * ordinary request on the agent API — this transport never becomes a second way
 * into the gateway.
 *
 * Responses are single JSON objects rather than Server-Sent Events. The
 * protocol allows that, and a Worker response that finishes immediately is both
 * simpler and cheaper than holding a stream open for a result that is already
 * known. GET and DELETE therefore answer 405: there is no standalone stream and
 * no session to terminate.
 */

import { resolveAgentIdentity } from '../auth/middleware';
import { configFrom } from '../config';
import { HttpError, isCorsOriginAllowed, problem, toErrorResponse } from '../lib/http';
import {
	ERROR_CODE,
	idOf,
	isObject,
	type JsonRpcObject,
	type JsonRpcResponse,
	rpcError,
	RpcHttpError,
} from './protocol';
import { dispatchMessage, negotiate, type McpServerContext } from './server';

/** Matches the gateway's replay cap: an .ics or .vcf is never near this. */
const MAX_REQUEST_BYTES = 16 * 1024 * 1024;

const CORS_METHODS = ['POST', 'OPTIONS'];
const CORS_HEADERS =
	'Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Method, Mcp-Name, Mcp-Session-Id, Last-Event-ID';

export async function handleMcpRequest(
	request: Request,
	env: Env,
	ctx: ExecutionContext,
): Promise<Response> {
	const config = configFrom(env);
	const origin = request.headers.get('origin');
	const corsOrigin = isCorsOriginAllowed(origin, config.agentCorsOrigin);

	try {
		if (request.method === 'OPTIONS') {
			if (!request.headers.get('access-control-request-method')) return methodNotAllowed();
			if (!corsOrigin) {
				throw new HttpError(403, 'cors_not_allowed', 'This origin is not allowed to call the MCP endpoint.');
			}
			return preflight(corsOrigin);
		}

		// The protocol requires Origin validation to defeat DNS rebinding. A
		// non-browser client sends no Origin at all, which is why absence is fine
		// and a present-but-unlisted origin is not.
		if (origin && !corsOrigin) {
			throw new HttpError(403, 'origin_not_allowed', 'This origin is not allowed to call the MCP endpoint.');
		}

		const response = await route(request, env, ctx);
		return corsOrigin ? applyCors(response, corsOrigin) : response;
	} catch (error) {
		const response = toErrorResponse(error);
		// 401 is the transport's own answer, and a client needs the challenge to
		// know which scheme to present — including where to find the OAuth
		// protected-resource metadata.
		const challenged =
			error instanceof HttpError && error.status === 401 ? withBearerChallenge(response, request) : response;
		return corsOrigin ? applyCors(challenged, corsOrigin) : challenged;
	}
}

async function route(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
	if (request.method !== 'POST') return methodNotAllowed();

	// Authentication happens before the body is read: an anonymous request has
	// no capabilities to negotiate, and nothing it sends is examined.
	await resolveAgentIdentity(env, request);

	const declaredLength = Number.parseInt(request.headers.get('content-length') ?? '', 10);
	if (Number.isFinite(declaredLength) && declaredLength > MAX_REQUEST_BYTES) return tooLarge();

	const text = await request.text();
	if (new TextEncoder().encode(text).byteLength > MAX_REQUEST_BYTES) return tooLarge();

	let payload: unknown;
	try {
		payload = JSON.parse(text) as unknown;
	} catch {
		return jsonRpcHttp(400, rpcError(null, ERROR_CODE.parse, 'Parse error'));
	}

	// Batches existed in 2025-03-26. The modern revisions send one message per
	// POST, but answering an array costs nothing and keeps old clients working.
	const batch = Array.isArray(payload);
	const messages: unknown[] = Array.isArray(payload) ? payload : [payload];
	if (messages.length === 0) {
		return jsonRpcHttp(400, rpcError(null, ERROR_CODE.invalidRequest, 'An empty batch is not a valid request.'));
	}

	const context: McpServerContext = { request, env, ctx };
	const responses: JsonRpcResponse[] = [];
	let status = 200;
	let version: string | null = null;

	for (const raw of messages) {
		if (!isObject(raw)) {
			responses.push(rpcError(null, ERROR_CODE.invalidRequest, 'Each message must be a JSON object.'));
			continue;
		}
		const message = raw as JsonRpcObject;
		const id = idOf(message);
		if (message.jsonrpc !== '2.0' || typeof message.method !== 'string') {
			responses.push(
				rpcError(id, ERROR_CODE.invalidRequest, 'Each message must be a JSON-RPC 2.0 request or notification.'),
			);
			continue;
		}

		try {
			const epoch = negotiate(request, message);
			version = epoch.version;
			const outcome = await dispatchMessage(message, epoch, context);
			if (outcome.response) {
				// A notification's 202 only applies when the whole batch is
				// notifications; it must not override a real response's status.
				status = outcome.status;
				responses.push(outcome.response);
			}
		} catch (error) {
			if (!(error instanceof RpcHttpError)) throw error;
			// A batch reports each failure inline; a single request reports it as
			// the HTTP status, which is what a modern client inspects.
			if (batch) {
				responses.push(error.rpc);
				continue;
			}
			return jsonRpcHttp(error.status, error.rpc, version);
		}
	}

	if (responses.length === 0) {
		return new Response(null, {
			status: 202,
			headers: {
				'cache-control': 'no-store',
				...(version ? { 'mcp-protocol-version': version } : {}),
			},
		});
	}

	return jsonRpcHttp(status, batch ? responses : responses[0], version);
}

function withBearerChallenge(response: Response, request: Request): Response {
	const headers = new Headers(response.headers);
	const origin = new URL(request.url).origin;
	headers.set(
		'www-authenticate',
		`Bearer realm="muse-proxy", resource_metadata="${origin}/.well-known/oauth-protected-resource", scope="mcp"`,
	);
	return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

function jsonRpcHttp(status: number, body: unknown, version: string | null = null): Response {
	const headers = new Headers({
		'content-type': 'application/json; charset=utf-8',
		'cache-control': 'no-store',
	});
	if (version) headers.set('mcp-protocol-version', version);
	return new Response(JSON.stringify(body), { status, headers });
}

function methodNotAllowed(): Response {
	return new Response(null, {
		status: 405,
		headers: {
			allow: 'POST',
			'cache-control': 'no-store',
		},
	});
}

function tooLarge(): Response {
	return problem(
		413,
		'body_too_large',
		`An MCP request may be at most ${MAX_REQUEST_BYTES} bytes. A calendar or contact document is far smaller than this.`,
	);
}

function preflight(allowOrigin: string): Response {
	return new Response(null, {
		status: 204,
		headers: {
			'Access-Control-Allow-Origin': allowOrigin,
			'Access-Control-Allow-Methods': CORS_METHODS.join(', '),
			'Access-Control-Allow-Headers': CORS_HEADERS,
			'Access-Control-Max-Age': '600',
			Vary: 'Origin',
		},
	});
}

function applyCors(response: Response, origin: string): Response {
	const headers = new Headers(response.headers);
	headers.set('Access-Control-Allow-Origin', origin);
	headers.set('Access-Control-Expose-Headers', 'MCP-Protocol-Version, X-Muse-Api-Version, X-Muse-Notices');
	headers.append('Vary', 'Origin');
	return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}
