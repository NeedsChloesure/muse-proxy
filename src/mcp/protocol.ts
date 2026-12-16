/**
 * MCP wire primitives.
 *
 * Two protocol eras share this endpoint, and this file is where that difference
 * is named rather than scattered:
 *
 *   - modern: the stateless revision (2026-07-28). Version, identity and client
 *     capabilities travel in each request's `_meta`, `server/discover` is the
 *     mandatory discovery RPC, and every result carries `resultType`;
 *   - legacy: the `initialize` handshake used by 2025-11-25 and earlier, where
 *     `initialize` negotiates a version for the rest of the conversation.
 *
 * No session id is ever minted. The tool surface is derived from the deployment
 * and scoped per request by the API key, so there is nothing to keep across
 * requests and a Worker isolate cannot promise that it would survive one.
 */

import { API_VERSION } from '../types';

/** Current revision: per-request metadata, no sessions, no handshake. */
export const MODERN_PROTOCOL_VERSION = '2026-07-28';

/** Handshake-based revisions this endpoint still answers. Newest first. */
export const LEGACY_PROTOCOL_VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26'] as const;

export const SUPPORTED_PROTOCOL_VERSIONS: readonly string[] = [
	MODERN_PROTOCOL_VERSION,
	...LEGACY_PROTOCOL_VERSIONS,
];

/**
 * What a request with no version anywhere is assumed to speak. Versions before
 * 2025-06-18 had no `MCP-Protocol-Version` header, so an absent header is not an
 * error — it is a 2025-03-26 caller.
 */
export const DEFAULT_LEGACY_VERSION = '2025-03-26';

export const SERVER_INFO = { name: 'muse-proxy', version: API_VERSION };

/** Reserved `_meta` keys. The prefix is part of the protocol, not decoration. */
export const META_PROTOCOL_VERSION = 'io.modelcontextprotocol/protocolVersion';
export const META_SERVER_INFO = 'io.modelcontextprotocol/serverInfo';

export const ERROR_CODE = {
	parse: -32700,
	invalidRequest: -32600,
	methodNotFound: -32601,
	invalidParams: -32602,
	internal: -32603,
	/** Reserved range: the headers do not match the body. */
	headerMismatch: -32020,
	/** Reserved range: the declared protocol version is not implemented. */
	unsupportedProtocolVersion: -32022,
} as const;

export type JsonRpcId = string | number | null;

export interface JsonRpcError {
	code: number;
	message: string;
	data?: unknown;
}

export interface JsonRpcResponse {
	jsonrpc: '2.0';
	id: JsonRpcId;
	result?: unknown;
	error?: JsonRpcError;
}

/** A decoded message before its shape has been validated. */
export type JsonRpcObject = Record<string, unknown>;

export interface Epoch {
	era: 'modern' | 'legacy';
	version: string;
}

export function isObject(value: unknown): value is Record<string, unknown> {
	return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export function idOf(message: JsonRpcObject): JsonRpcId {
	const id = message.id;
	if (typeof id === 'string' || typeof id === 'number') return id;
	return null;
}

export function rpcResult(id: JsonRpcId, result: unknown): JsonRpcResponse {
	return { jsonrpc: '2.0', id, result };
}

export function rpcError(id: JsonRpcId, code: number, message: string, data?: unknown): JsonRpcResponse {
	return { jsonrpc: '2.0', id, error: { code, message, ...(data === undefined ? {} : { data }) } };
}

/**
 * A JSON-RPC error that the transport also has to express as an HTTP status.
 *
 * Header and version failures are transport-level by definition: the request
 * never became a valid MCP message, so the status code is how an intermediary
 * learns that. Tool failures are not in this class — they travel inside a
 * successful `tools/call` result with `isError: true`, where a model can read
 * them and correct itself.
 */
export class RpcHttpError extends Error {
	constructor(
		readonly status: number,
		readonly rpc: JsonRpcResponse,
	) {
		super(rpc.error?.message ?? 'MCP request failed');
		this.name = 'RpcHttpError';
	}
}

export function unsupportedVersion(id: JsonRpcId, requested: string): RpcHttpError {
	return new RpcHttpError(
		400,
		rpcError(id, ERROR_CODE.unsupportedProtocolVersion, 'Unsupported protocol version', {
			supported: SUPPORTED_PROTOCOL_VERSIONS,
			requested,
		}),
	);
}

export function headerMismatch(id: JsonRpcId, message: string): RpcHttpError {
	return new RpcHttpError(400, rpcError(id, ERROR_CODE.headerMismatch, message));
}
