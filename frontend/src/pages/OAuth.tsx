import { useState } from 'react';
import { Link } from 'react-router-dom';

import { Alert, relativeTime, useAsync } from '../components';
import { api, errorMessage, type OAuthGrant } from '../lib/api';

/** Authorized OAuth clients: what scopes they have, which key they act as, and how to revoke them. */
export function OAuthPage() {
	const [reloadKey, setReloadKey] = useState(0);
	const loaded = useAsync(() => api.oauth.list(), [reloadKey]);
	const [error, setError] = useState<string | null>(null);
	const [busy, setBusy] = useState<string | null>(null);

	const grants = loaded.data?.grants ?? [];

	async function revoke(grant: OAuthGrant) {
		const label = `${grant.clientName} on key '${grant.keyName}'`;
		if (!window.confirm(`Revoke this OAuth authorization (${label})? The app stops working immediately.`)) return;
		setBusy(grantRowKey(grant));
		setError(null);
		try {
			await api.oauth.revoke({
				clientId: grant.clientId,
				keyId: grant.keyId,
				resource: grant.resource,
				scope: grant.scope,
			});
			setReloadKey((value) => value + 1);
		} catch (cause) {
			setError(errorMessage(cause));
		} finally {
			setBusy(null);
		}
	}

	return (
		<>
			<h1>Authorized OAuth apps</h1>
			<p className="lead">
				MCP clients you approved with OAuth. Each one acts as one of your API keys and keeps the scopes it was granted.
				Revoking an authorization immediately deletes its access and refresh tokens.
			</p>

			<Alert>{error ?? loaded.error}</Alert>

			<div className="panel">
				<h2>Active authorizations</h2>
				{loaded.loading ? (
					<p className="muted">Loading…</p>
				) : grants.length === 0 ? (
					<p className="muted">No OAuth apps are authorized yet.</p>
				) : (
					<table>
						<thead>
							<tr>
								<th>App</th>
								<th>Scopes</th>
								<th>API key</th>
								<th>Resource</th>
								<th>Tokens</th>
								<th>Granted</th>
								<th className="nowrap">Actions</th>
							</tr>
						</thead>
						<tbody>
							{grants.map((grant) => {
								const rowKey = grantRowKey(grant);
								const scopes = grant.scope.split(/\s+/).filter(Boolean);
								return (
									<tr key={rowKey}>
										<td>
											<strong>{grant.clientName}</strong>
											<div className="muted mono">{grant.clientId}</div>
										</td>
										<td>
											{scopes.map((scope) => (
												<span key={scope} className="pill ok">
													{scope}
												</span>
											))}
										</td>
										<td>
											<Link to={`/keys/${grant.keyId}`}>{grant.keyName}</Link>
											<div className="muted mono">{grant.keyPrefix}…</div>
										</td>
										<td className="mono">{grant.resource}</td>
										<td className="muted nowrap">
											{grant.accessTokens} access · {grant.refreshTokens} refresh
										</td>
										<td className="muted nowrap" title={new Date(grant.createdAt).toLocaleString()}>
											{relativeTime(grant.createdAt)}
										</td>
										<td className="nowrap" style={{ textAlign: 'right' }}>
											<button className="danger" disabled={busy !== null} onClick={() => void revoke(grant)}>
												{busy === rowKey ? 'Revoking…' : 'Revoke'}
											</button>
										</td>
									</tr>
								);
							})}
						</tbody>
					</table>
				)}
			</div>
		</>
	);
}

function grantRowKey(grant: OAuthGrant): string {
	return `${grant.clientId}\u0000${grant.keyId}\u0000${grant.resource}\u0000${grant.scope}`;
}
