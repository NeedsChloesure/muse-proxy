import { Link } from 'react-router-dom';

import { Alert, StatusPill, relativeTime, useAsync } from '../components';
import { api, configSummary, type Connection, type Meta, type ProviderField } from '../lib/api';
import { keyUsageState } from '../lib/keyActivity';

/** Connections overview: accounts linked, what agents can reach, and key health. */
export function Dashboard({ filter = '' }: { filter?: string }) {
	const connections = useAsync(() => api.connections.list(), []);
	const keys = useAsync(() => api.keys.list(), []);
	const meta = useAsync(() => api.meta(), []);

	const list = connections.data?.connections ?? [];
	const keyList = keys.data?.keys ?? [];
	const activeKeys = keyList.filter((key) => key.active).length;
	// A dead key that was in use when it died: its agent is plausibly still
	// running and hitting walls. Worth naming on the dashboard, not just in the
	// key list.
	const suspectKeys = keyList.filter((key) => keyUsageState(key, Date.now()) === 'suspect').length;
	const openResources = list.reduce(
		(sum, connection) => sum + connection.resources.filter((resource) => resource.maxAccess !== 'none').length,
		0,
	);
	const totalResources = list.reduce((sum, connection) => sum + connection.resources.length, 0);

	const query = filter.trim().toLowerCase();
	const visible = query ? list.filter((connection) => matches(connection, query, meta.data)) : list;

	const attention = list.filter((connection) => connection.status !== 'ok').length;
	const oldestSync = list.length > 0 ? Math.min(...list.map((connection) => connection.updatedAt)) : null;

	return (
		<>
			<div className="page-head">
				<h1>Connections</h1>
				<p className="lead">Your accounts, behind one door. Agents get keys, never passwords.</p>
			</div>

			<Alert>{connections.error ?? keys.error}</Alert>

			<div className="stats">
				<div className="stat">
					<span className="stat-value">{list.length}</span>
					<span className="stat-label">accounts linked</span>
				</div>
				<div className="stat">
					<span className="stat-value">
						{openResources} of {totalResources}
					</span>
					<span className="stat-label">resources open to agents</span>
				</div>
				<div className="stat">
					<span className="stat-value">{activeKeys}</span>
					<span className="stat-label">active keys</span>
				</div>
				{suspectKeys > 0 ? (
					<div className="stat warn">
						<span className="stat-value">{suspectKeys}</span>
						<span className="stat-label">
							{suspectKeys === 1 ? 'expired key still in use' : 'expired keys still in use'}
						</span>
					</div>
				) : null}
			</div>

			<div className="section-head">
				<span className="section-title">Accounts</span>
				{list.length === 0 ? null : attention > 0 ? (
					<span className="section-meta" style={{ color: 'var(--gold)' }}>
						{attention} account{attention === 1 ? '' : 's'} need{attention === 1 ? 's' : ''} attention
					</span>
				) : oldestSync !== null ? (
					<span className="section-meta">All synced {relativeTime(oldestSync)}</span>
				) : null}
			</div>

			{connections.loading ? (
				<p className="muted">Loading…</p>
			) : list.length === 0 ? (
				<div className="empty">
					<p>No accounts linked yet.</p>
					<p className="hint">
						Add a service and Muse Proxy will sign in, discover what it exposes, and let you scope each resource per key.
					</p>
				</div>
			) : visible.length === 0 ? (
				<div className="empty">
					<p>No accounts match “{filter.trim()}”.</p>
				</div>
			) : (
				<div className="acct-list">
					{visible.map((connection) => (
						<ConnectionCard key={connection.id} connection={connection} meta={meta.data} />
					))}
				</div>
			)}

			{list.length > 0 ? (
				<div className="note">
					A key can only be narrower than the account it uses. Close a collection here and every key on this account
					shrinks with it.
				</div>
			) : null}
		</>
	);
}

function ConnectionCard({ connection, meta }: { connection: Connection; meta: Meta | null }) {
	const fields = fieldsFor(meta, connection.provider);
	const enabled = connection.resources.filter((resource) => resource.maxAccess !== 'none').length;
	const total = connection.resources.length;
	// Open collections first, closed ones last, so the chips read as a status strip.
	const ordered = [...connection.resources].sort(
		(a, b) => Number(a.maxAccess === 'none') - Number(b.maxAccess === 'none'),
	);
	const openTone = total > 0 && enabled * 2 >= total ? 'ok' : 'warn';
	const statusTone = connection.status === 'ok' ? '' : connection.status === 'error' ? ' bad' : ' warn';
	const provider = meta?.providers.find((entry) => entry.type === connection.provider);
	const typeLabel = provider?.displayName.split(' / ')[0] ?? connection.provider;

	return (
		<Link to={`/connections/${connection.id}`} className="acct">
			<div className="acct-top">
				<div className="acct-id">
					<span className={`acct-dot${statusTone}`} aria-hidden="true" />
					<div className="acct-name">
						<span className="acct-title">{connection.label}</span>
						<span className="acct-host mono">{hostOf(connection, fields)}</span>
					</div>
				</div>
				<div className="acct-tags">
					<span className="tag">{typeLabel}</span>
					<span className={`open-pill ${openTone}`}>
						{enabled} of {total} open
					</span>
					<StatusPill status={connection.status} />
				</div>
			</div>
			{connection.lastError ? <div className="acct-error">{connection.lastError}</div> : null}
			<div className="acct-bottom">
				<div className="chips">
					{connection.resources.length === 0 ? (
						<span className="chip closed">No collections discovered</span>
					) : (
						ordered.map((resource) => {
							const open = resource.maxAccess !== 'none';
							const name =
								resource.displayName ??
								resource.resourceKey.split('/').filter(Boolean).pop() ??
								resource.resourceKey;
							return (
								<span key={resource.id} className={`chip${open ? '' : ' closed'}`}>
									{name}
									{open ? '' : ' · closed'}
								</span>
							);
						})
					)}
				</div>
				<span className="acct-open">Open →</span>
			</div>
		</Link>
	);
}

/** A connection's line summary uses the field order its provider declares. */
function fieldsFor(meta: Meta | null, provider: string): readonly ProviderField[] {
	return meta?.providers.find((entry) => entry.type === provider)?.fields ?? [];
}

/** The host an account points at, without the scheme or trailing path. */
function hostOf(connection: Connection, fields: readonly ProviderField[]): string {
	const summary = configSummary(connection.config, fields);
	if (!summary) return connection.provider === 'mail' ? 'hosted by this Worker' : connection.provider;
	try {
		return new URL(summary).host;
	} catch {
		return summary;
	}
}

function matches(connection: Connection, query: string, meta: Meta | null): boolean {
	const fields = fieldsFor(meta, connection.provider);
	const haystack = [
		connection.label,
		connection.provider,
		connection.username ?? '',
		configSummary(connection.config, fields),
		...connection.resources.flatMap((resource) => [resource.resourceKey, resource.displayName ?? '']),
	]
		.join(' ')
		.toLowerCase();
	return haystack.includes(query);
}
