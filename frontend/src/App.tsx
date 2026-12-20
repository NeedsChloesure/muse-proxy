import { useEffect, useState } from 'react';
import { Link, Route, Routes, useLocation } from 'react-router-dom';

import { api, type Account, type Meta } from './lib/api';
import { AuthScreen } from './pages/Auth';
import { ConnectionDetail } from './pages/ConnectionDetail';
import { ConnectionNew } from './pages/ConnectionNew';
import { Dashboard } from './pages/Dashboard';
import { KeyDetailPage, KeysPage } from './pages/Keys';
import { MailboxPage, MailPage, MessagePage } from './pages/Mail';
import { SettingsPage } from './pages/Misc';
import { OAuthPage } from './pages/OAuth';
import { CogIcon, KeyIcon, MailIcon, MoonIcon, PlugIcon, SunIcon } from './icons';

export function App() {
	const [phase, setPhase] = useState<'loading' | 'anon' | 'ready'>('loading');
	const [account, setAccount] = useState<Account | null>(null);
	const [meta, setMeta] = useState<Meta | null>(null);

	useEffect(() => {
		void api
			.meta()
			.then(setMeta)
			.catch(() => undefined);

		void api
			.me()
			.then(({ account: found }) => {
				setAccount(found);
				setPhase('ready');
			})
			.catch(() => setPhase('anon'));
	}, []);

	if (phase === 'loading') return <div className="center">Loading…</div>;

	if (phase === 'anon' || !account) {
		return (
			<div className="center">
				<div style={{ width: '100%', maxWidth: '24rem' }}>
					<AuthScreen
						meta={meta}
						onAuthed={(authed) => {
							setAccount(authed);
							setPhase('ready');
						}}
					/>
				</div>
			</div>
		);
	}

	return (
		<Shell
			account={account}
			onSignOut={() => {
				setAccount(null);
				setPhase('anon');
			}}
		/>
	);
}

function Shell({ account, onSignOut }: { account: Account; onSignOut: () => void }) {
	const location = useLocation();
	const [search, setSearch] = useState('');
	const path = location.pathname;
	const onConnections = path === '/';

	const navItems = [
		{ to: '/', icon: <PlugIcon />, label: 'Connections', active: path === '/' || path.startsWith('/connections') },
		{ to: '/mail', icon: <MailIcon />, label: 'Mail', active: path.startsWith('/mail') },
		{ to: '/keys', icon: <KeyIcon />, label: 'API keys', active: path.startsWith('/keys') },
		{ to: '/settings', icon: <CogIcon />, label: 'Settings', active: path.startsWith('/settings') },
	];
	const initials = account.username.slice(0, 2).toLowerCase();

	return (
		<div className="app">
			<nav className="rail" aria-label="Main">
				<Link to="/" className="rail-mark" aria-label="Muse Proxy home">
					m/
				</Link>
				{navItems.map((item) => (
					<Link
						key={item.to}
						to={item.to}
						className={`rail-item${item.active ? ' active' : ''}`}
						title={item.label}
						aria-label={item.label}
						aria-current={item.active ? 'page' : undefined}
					>
						<span className="rail-icon">{item.icon}</span>
					</Link>
				))}
				<div className="rail-spacer" />
				<Link
					to="/settings"
					className="rail-avatar"
					title={`${account.username}${account.isAdmin ? ' · admin' : ''}`}
					aria-label={`Account: ${account.username}`}
				>
					{initials}
				</Link>
			</nav>

			<div className="workspace">
				<header className="topbar">
					<div className="crumb">
						<Link to="/">Muse Proxy</Link>
						<span className="crumb-sep">/</span>
						<span>{sectionLabel(path)}</span>
					</div>
					<div className="top-actions">
						{onConnections ? (
							<>
								<input
									className="search"
									value={search}
									onChange={(event) => setSearch(event.target.value)}
									placeholder="Find an account"
									aria-label="Find an account"
								/>
								<Link to="/connections/new" className="btn">
									Add connection
								</Link>
							</>
						) : null}
						<ThemeToggle />
					</div>
				</header>

				<main className="content">
					<Routes>
						<Route path="/" element={<Dashboard filter={search} />} />
						<Route path="/connections/new" element={<ConnectionNew />} />
						<Route path="/connections/:id" element={<ConnectionDetail />} />
						<Route path="/mail" element={<MailPage />} />
						<Route path="/mail/mailboxes/:address" element={<MailboxPage />} />
						<Route path="/mail/messages/:id" element={<MessagePage />} />
						<Route path="/keys" element={<KeysPage />} />
						<Route path="/keys/:id" element={<KeyDetailPage />} />
						<Route path="/oauth" element={<OAuthPage />} />
						<Route
							path="/settings"
							element={
								<SettingsPage
									account={account}
									onSignOut={() => {
										void api.logout().catch(() => undefined);
										onSignOut();
									}}
								/>
							}
						/>
						<Route path="*" element={<p className="muted">Page not found.</p>} />
					</Routes>
				</main>
			</div>
		</div>
	);
}

type Theme = 'light' | 'dark';
const THEME_KEY = 'muse-theme';

/**
 * Light/dark choice. The inline script in index.html sets the starting value
 * before first paint, so the page never flashes the other theme. A stored
 * choice wins; otherwise the page follows the system setting live.
 */
function useTheme(): [Theme, () => void] {
	const [theme, setTheme] = useState<Theme>(() =>
		document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light',
	);

	useEffect(() => {
		document.documentElement.dataset.theme = theme;
	}, [theme]);

	useEffect(() => {
		let stored: string | null = null;
		try {
			stored = localStorage.getItem(THEME_KEY);
		} catch {
			/* storage can be blocked; the system setting still works */
		}
		if (stored) return;
		const media = window.matchMedia('(prefers-color-scheme: dark)');
		const onChange = (event: MediaQueryListEvent) => setTheme(event.matches ? 'dark' : 'light');
		media.addEventListener('change', onChange);
		return () => media.removeEventListener('change', onChange);
	}, []);

	function toggle() {
		setTheme((current) => {
			const next: Theme = current === 'dark' ? 'light' : 'dark';
			try {
				localStorage.setItem(THEME_KEY, next);
			} catch {
				/* the choice still applies for this visit */
			}
			return next;
		});
	}

	return [theme, toggle];
}

function ThemeToggle() {
	const [theme, toggle] = useTheme();
	const dark = theme === 'dark';
	const label = dark ? 'Switch to light mode' : 'Switch to dark mode';
	return (
		<button type="button" className="icon-btn" onClick={toggle} title={label} aria-label={label}>
			{dark ? <SunIcon /> : <MoonIcon />}
		</button>
	);
}

function sectionLabel(path: string): string {
	if (path === '/') return 'Connections';
	if (path === '/connections/new') return 'Add a connection';
	if (path.startsWith('/connections')) return 'Connection';
	if (path.startsWith('/mail')) return 'Mail';
	if (path.startsWith('/keys')) return 'API keys';
	if (path === '/oauth') return 'OAuth apps';
	if (path.startsWith('/settings')) return 'Settings';
	return 'Not found';
}
