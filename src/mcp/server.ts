/**
 * The MCP JSON-RPC layer.
 *
 * This module answers protocol messages and knows nothing about HTTP: the
 * transport (status codes, headers, auth) lives in `router.ts`. The split keeps
 * the era rules — modern per-request metadata versus the legacy handshake — in
 * one place, where a version mistake is a visible branch rather than an implicit
 * assumption.
 *
 * The server is stateless by design. It issues no `Mcp-Session-Id`, and the same
 * answer is produced for the same message and key whatever came before it.
 */

import { HttpError } from '../lib/http';
import {
	DEFAULT_LEGACY_VERSION,
	ERROR_CODE,
	headerMismatch,
	idOf,
	isObject,
	LEGACY_PROTOCOL_VERSIONS,
	META_PROTOCOL_VERSION,
	META_SERVER_INFO,
	MODERN_PROTOCOL_VERSION,
	rpcError,
	rpcResult,
	RpcHttpError,
	SERVER_INFO,
	SUPPORTED_PROTOCOL_VERSIONS,
	unsupportedVersion,
	type Epoch,
	type JsonRpcId,
	type JsonRpcObject,
	type JsonRpcResponse,
} from './protocol';
import { getTool, toolList, type ToolExecutionResult } from './tools';

export const INSTRUCTIONS =
	'Scoped access to calendars, address books and mail. Call muse_catalog first: it lists the connections ' +
	'this key can reach, each resource key, and your effective access. Read muse_notices and report anything ' +
	'that affects your work to the human you act for. Access is the intersection of the connection owner’s ' +
	'per-resource ceiling and this key’s grants; a refusal names the required level, the effective level and ' +
	'the resources you may use instead. Widening it is a human action, so do not retry a refused write unchanged.';

export interface McpServerContext {
	request: Request;
	env: Env;
	ctx: ExecutionContext;
}

export interface DispatchOutcome {
	/** Null for a notification, which the transport acknowledges with 202. */
	response: JsonRpcResponse | null;
	/** HTTP status for a single-message exchange. */
	status: number;
}

function paramsOf(message: JsonRpcObject): Record<string, unknown> {
	return isObject(message.params) ? message.params : {};
}

function metaOf(message: JsonRpcObject): Record<string, unknown> {
	const meta = paramsOf(message)._meta;
	return isObject(meta) ? meta : {};
}

function serverMeta(): Record<string, unknown> {
	return { [META_SERVER_INFO]: SERVER_INFO };
}

function modernResult(payload: Record<string, unknown>): Record<string, unknown> {
	return { resultType: 'complete', ...payload, _meta: serverMeta() };
}

/**
 * Decide which era a message speaks, and validate the headers a modern request
 * mirrors from its body.
 *
 * The mirrored headers exist so an intermediary can route without parsing JSON.
 * They are therefore only trustworthy when they agree with the body, which is
 * why a mismatch is refused rather than reconciled: a proxy acting on one value
 * while this server acts on the other is exactly the confusion the rule exists
 * to prevent.
 */
export function negotiate(request: Request, message: JsonRpcObject): Epoch {
	const id = idOf(message);
	const isNotification = message.id === undefined;
	const header = request.headers.get('mcp-protocol-version')?.trim() ?? null;
	const declaredRaw = metaOf(message)[META_PROTOCOL_VERSION];
	const declared = typeof declaredRaw === 'string' ? declaredRaw : null;

	if (header !== null && header !== '') {
		if (!SUPPORTED_PROTOCOL_VERSIONS.includes(header)) throw unsupportedVersion(id, header);

		if (header === MODERN_PROTOCOL_VERSION) {
			if (declared === null) {
				throw headerMismatch(
					id,
					`Header mismatch: MCP-Protocol-Version is ${header} but the request _meta has no ${META_PROTOCOL_VERSION}.`,
				);
			}
			if (declared !== header) {
				throw headerMismatch(
					id,
					`Header mismatch: MCP-Protocol-Version is '${header}' but the request _meta declares '${declared}'.`,
				);
			}
			if (!isNotification) validateMirroredHeaders(request, message, id);
			return { era: 'modern', version: header };
		}

		if (declared !== null && !SUPPORTED_PROTOCOL_VERSIONS.includes(declared)) {
			throw unsupportedVersion(id, declared);
		}
		// A legacy client has no reason to send both, but if it does the header is
		// the version the transport negotiated, so it wins.
		return { era: 'legacy', version: header };
	}

	if (declared !== null) {
		if (!SUPPORTED_PROTOCOL_VERSIONS.includes(declared)) throw unsupportedVersion(id, declared);
		if (declared === MODERN_PROTOCOL_VERSION) {
			throw headerMismatch(
				id,
				'A modern request must carry the MCP-Protocol-Version header alongside the _meta protocol version.',
			);
		}
		return { era: 'legacy', version: declared };
	}

	// Before 2025-06-18 neither the header nor `_meta` existed.
	return { era: 'legacy', version: DEFAULT_LEGACY_VERSION };
}

function validateMirroredHeaders(request: Request, message: JsonRpcObject, id: JsonRpcId): void {
	const method = String(message.method);
	const methodHeader = request.headers.get('mcp-method');
	if (methodHeader === null || methodHeader.trim() === '') {
		throw headerMismatch(id, 'Header mismatch: the Mcp-Method header is required.');
	}
	if (methodHeader.trim() !== method) {
		throw headerMismatch(
			id,
			`Header mismatch: Mcp-Method header value '${methodHeader.trim()}' does not match body value '${method}'.`,
		);
	}

	// Only these methods name a target in `params`; the others have no Mcp-Name.
	const nameSource =
		method === 'tools/call' || method === 'prompts/get'
			? paramsOf(message).name
			: method === 'resources/read'
				? paramsOf(message).uri
				: undefined;
	if (nameSource === undefined) return;
	if (typeof nameSource !== 'string') return;

	const nameHeader = request.headers.get('mcp-name');
	if (nameHeader === null) {
		throw headerMismatch(id, `Header mismatch: the Mcp-Name header is required for ${method}.`);
	}
	if (nameHeader !== nameSource) {
		throw headerMismatch(
			id,
			`Header mismatch: Mcp-Name header value '${nameHeader}' does not match body value '${nameSource}'.`,
		);
	}
}

function unsupportedMethod(id: JsonRpcId, epoch: Epoch, method: string): DispatchOutcome {
	// Modern servers use 404 for an RPC they do not implement; legacy clients
	// only ever looked at the JSON-RPC error.
	return {
		response: rpcError(id, ERROR_CODE.methodNotFound, `Method not found: ${method}`),
		status: epoch.era === 'modern' ? 404 : 200,
	};
}

function toolFailure(error: unknown): ToolExecutionResult {
	if (error instanceof HttpError) {
		return {
			content: [
				{
					type: 'text',
					text: JSON.stringify({
						ok: false,
						error: { code: error.code, message: error.message, ...(error.details ? { details: error.details } : {}) },
					}),
				},
			],
			isError: true,
		};
	}
	console.error('mcp.tool_failed', error);
	return { content: [{ type: 'text', text: 'The tool failed unexpectedly. Repeating the call unchanged will not help.' }], isError: true };
}

/** Answer one decoded JSON-RPC message. */
export async function dispatchMessage(
	message: JsonRpcObject,
	epoch: Epoch,
	context: McpServerContext,
): Promise<DispatchOutcome> {
	const id = idOf(message);
	const method = typeof message.method === 'string' ? message.method : null;
	if (method === null) {
		throw new RpcHttpError(400, rpcError(id, ERROR_CODE.invalidRequest, 'Every message must carry a string method.'));
	}

	// Notifications carry no id and get no response. The core protocol defines
	// none this server has to act on, so accepting them is the whole behaviour.
	if (message.id === undefined) return { response: null, status: 202 };

	if (method === 'server/discover') {
		return {
			response: rpcResult(id, {
				resultType: 'complete',
				supportedVersions: [...SUPPORTED_PROTOCOL_VERSIONS],
				capabilities: { tools: {} },
				_meta: serverMeta(),
				instructions: INSTRUCTIONS,
				ttlMs: 3_600_000,
				cacheScope: 'public',
			}),
			status: 200,
		};
	}

	if (method === 'initialize') {
		// Removed in the stateless revision, where `server/discover` replaced it.
		if (epoch.era === 'modern') return unsupportedMethod(id, epoch, method);

		const requested = paramsOf(message).protocolVersion;
		const version =
			typeof requested === 'string' && (LEGACY_PROTOCOL_VERSIONS as readonly string[]).includes(requested)
				? requested
				: LEGACY_PROTOCOL_VERSIONS[0];
		return {
			response: rpcResult(id, {
				protocolVersion: version,
				capabilities: { tools: { listChanged: false } },
				serverInfo: SERVER_INFO,
				instructions: INSTRUCTIONS,
			}),
			status: 200,
		};
	}

	if (method === 'ping') {
		// Removed alongside the handshake; a legacy client still uses it as a liveness probe.
		if (epoch.era === 'modern') return unsupportedMethod(id, epoch, method);
		return { response: rpcResult(id, {}), status: 200 };
	}

	if (method === 'tools/list') {
		const tools = toolList();
		const payload: Record<string, unknown> = { tools };
		if (epoch.era === 'modern') {
			// Ordered deterministically above, so a client may cache it. `private`
			// because the response is only served to an authenticated key.
			Object.assign(payload, { ttlMs: 300_000, cacheScope: 'private' });
			return { response: rpcResult(id, modernResult(payload)), status: 200 };
		}
		return { response: rpcResult(id, payload), status: 200 };
	}

	if (method === 'tools/call') {
		const params = paramsOf(message);
		const name = params.name;
		if (typeof name !== 'string' || name.length === 0) {
			return {
				response: rpcError(id, ERROR_CODE.invalidParams, "tools/call requires a string 'params.name'."),
				status: 200,
			};
		}
		const tool = getTool(name);
		if (!tool) {
			return { response: rpcError(id, ERROR_CODE.invalidParams, `Unknown tool: ${name}`), status: 200 };
		}

		const args = params.arguments === undefined || params.arguments === null ? {} : params.arguments;
		if (!isObject(args)) {
			return {
				response: rpcError(id, ERROR_CODE.invalidParams, "tools/call 'params.arguments' must be a JSON object."),
				status: 200,
			};
		}

		let execution: ToolExecutionResult;
		try {
			execution = await tool.run(args, context);
		} catch (error) {
			execution = toolFailure(error);
		}

		const payload: Record<string, unknown> = {
			content: execution.content,
			...(execution.structuredContent === undefined ? {} : { structuredContent: execution.structuredContent }),
			...(execution.isError ? { isError: true } : {}),
		};
		return {
			response: rpcResult(id, epoch.era === 'modern' ? modernResult(payload) : payload),
			status: 200,
		};
	}

	return unsupportedMethod(id, epoch, method);
}
