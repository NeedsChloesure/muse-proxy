/**
 * HTML pages served by the OAuth authorization endpoint.
 *
 * Only strings that have been escaped are placed into markup. Client-supplied
 * authorization values (redirect_uri, state, client_id) are deliberately never
 * passed to these renderers: the stored server-side transaction holds them, and
 * the forms carry only the transaction token.
 */

import type { ApiKey } from '../types';

export function escapeHtml(value: string): string {
	return value
		.replace(/&/g, '&amp;')
		.replace(/</g, '&lt;')
		.replace(/>/g, '&gt;')
		.replace(/"/g, '&quot;')
		.replace(/'/g, '&#39;');
}

export function htmlResponse(html: string, status = 200, extraHeaders: Record<string, string> = {}): Response {
	return new Response(html, {
		status,
		headers: {
			'content-type': 'text/html; charset=utf-8',
			'cache-control': 'no-store',
			'x-frame-options': 'DENY',
			// No form-action restriction: after consent the POST redirects to the
			// client's redirect_uri, and form-action also governs redirect targets,
			// so 'self' would block the browser from leaving this page.
			'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
			...extraHeaders,
		},
	});
}

export function htmlError(status: number, title: string, message: string): Response {
	return htmlResponse(page(title, `<h1>${escapeHtml(title)}</h1><p>${escapeHtml(message)}</p>`), status);
}

function page(title: string, body: string): string {
	return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)} — Muse Proxy</title>
<style>
body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:#101114;color:#e8e8ea;margin:0;padding:2rem;line-height:1.5}
main{max-width:34rem;margin:0 auto;background:#181a1f;border:1px solid #2a2d35;border-radius:10px;padding:1.5rem}
h1{font-size:1.35rem;margin:0 0 .75rem}h2{font-size:1.05rem;margin:1.25rem 0 .5rem}
label{display:block;margin:.75rem 0 .25rem;font-size:.9rem;color:#b9bcc6}
input[type=text],input[type=password]{width:100%;box-sizing:border-box;padding:.55rem .65rem;border-radius:6px;border:1px solid #333744;background:#0e0f12;color:inherit;font-size:1rem}
button{margin-top:1rem;padding:.55rem .9rem;border-radius:6px;border:0;background:#5b8cff;color:#fff;font-size:.95rem;cursor:pointer}
button.secondary{background:#2a2d35;color:#e8e8ea}
button.danger{background:#3a2225;color:#ffb4b4}
.row{display:flex;gap:.5rem;flex-wrap:wrap;align-items:center}
.muted{color:#9da1ad;font-size:.9rem}.error{background:#3a1f22;border:1px solid #6b2c33;color:#ffc7cc;padding:.5rem .65rem;border-radius:6px;margin-bottom:1rem}
.key{display:flex;gap:.5rem;align-items:flex-start;padding:.5rem;border:1px solid #2a2d35;border-radius:6px;margin:.4rem 0}
.key input{margin-top:.25rem}.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.85rem}
</style>
</head>
<body><main>${body}</main></body>
</html>`;
}

function hiddenTxnField(txnToken: string): string {
	return txnToken.length === 0 ? '' : `<input type="hidden" name="txn" value="${escapeHtml(txnToken)}">`;
}

export interface LoginView {
	origin: string;
	clientName: string;
	error: string | null;
	username: string;
	txnToken: string;
}

export function renderLoginPage(view: LoginView): string {
	return page(
		'Sign in',
		`<h1>Sign in to authorize ${escapeHtml(view.clientName)}</h1>
<p class="muted">${escapeHtml(view.clientName)} wants to connect to Muse Proxy. Sign in to choose which API key it may use.</p>
${view.error ? `<div class="error">${escapeHtml(view.error)}</div>` : ''}
<form method="post" action="${escapeHtml(view.origin)}/oauth/authorize">
${hiddenTxnField(view.txnToken)}
<input type="hidden" name="action" value="login">
<label for="username">Username</label>
<input id="username" type="text" name="username" autocomplete="username" value="${escapeHtml(view.username)}" required>
<label for="password">Password</label>
<input id="password" type="password" name="password" autocomplete="current-password" required>
<button type="submit">Sign in</button>
</form>`,
	);
}

export interface ConsentView {
	origin: string;
	clientName: string;
	username: string;
	keys: ApiKey[];
	error: string | null;
	txnToken: string;
}

export function renderConsentPage(view: ConsentView): string {
	const keyList =
		view.keys.length === 0
			? `<p class="muted">You have no active API keys. <a href="${escapeHtml(view.origin)}/user/keys">Create an API key</a> first, then return to this page.</p>`
			: view.keys
					.map(
						(key, index) => `<label class="key">
<input type="radio" name="key_id" value="${escapeHtml(key.id)}" ${index === 0 ? 'checked' : ''} required>
<span><strong>${escapeHtml(key.name)}</strong><br><span class="mono muted">${escapeHtml(key.prefix)}…</span></span>
</label>`,
					)
					.join('');

	return page(
		'Authorize',
		`<h1>Authorize ${escapeHtml(view.clientName)}</h1>
<p class="muted">Signed in as <strong>${escapeHtml(view.username)}</strong>. The client will be able to do anything the API key you choose below can do. You can delete the key or revoke access at any time.</p>
${view.error ? `<div class="error">${escapeHtml(view.error)}</div>` : ''}
<form method="post" action="${escapeHtml(view.origin)}/oauth/authorize">
${hiddenTxnField(view.txnToken)}
<input type="hidden" name="action" value="approve">
<h2>Act as API key</h2>
${keyList}
<div class="row">
${view.keys.length > 0 ? '<button type="submit">Authorize</button>' : ''}
</div>
</form>
<form method="post" action="${escapeHtml(view.origin)}/oauth/authorize">
${hiddenTxnField(view.txnToken)}
<input type="hidden" name="action" value="deny">
<button class="secondary" type="submit">Deny</button>
</form>`,
	);
}
