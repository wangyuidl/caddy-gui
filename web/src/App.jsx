import { useEffect, useState } from 'react';
import { api, loadMe, setCSRF } from './api';
import Dashboard from './pages/Dashboard';
import VHosts from './pages/VHosts';
import Certificates from './pages/Certificates';
import Service from './pages/Service';
import Logs from './pages/Logs';
import Backup from './pages/Backup';
import Settings from './pages/Settings';

const TABS = [
  { id: 'dashboard', label: 'Dashboard' },
  { id: 'vhosts', label: 'Vhosts' },
  { id: 'certificates', label: 'Certificates' },
  { id: 'service', label: 'Service' },
  { id: 'logs', label: 'Logs' },
  { id: 'backup', label: 'Backup' },
  { id: 'settings', label: 'Settings' },
];

function AuthCard({ needsBootstrap, onSuccess }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function submit(e) {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      if (needsBootstrap) {
        await api('/api/auth/bootstrap', { method: 'POST', body: { username, password } });
      } else {
        await api('/api/auth/login', { method: 'POST', body: { username, password } });
      }
      await onSuccess();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth-wrap">
      <form className="panel auth-card" onSubmit={submit}>
        <h1 style={{ marginBottom: 6 }}>
          Caddy <span style={{ color: 'var(--accent)' }}>GUI</span>
        </h1>
        <p className="subtitle">
          {needsBootstrap
            ? 'First run: create the admin account. After this, nobody can bootstrap again.'
            : 'Sign in to manage Caddy on this server.'}
        </p>
        {error && <div className="alert error">{error}</div>}
        <div className="field">
          <label>Username</label>
          <input type="text" value={username} onChange={(e) => setUsername(e.target.value)} required autoFocus />
        </div>
        <div className="field">
          <label>Password</label>
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required />
        </div>
        <button className="btn primary" type="submit" disabled={busy} style={{ width: '100%' }}>
          {busy ? 'Working…' : needsBootstrap ? 'Create admin account' : 'Sign in'}
        </button>
        {!needsBootstrap && (
          <p className="muted mt" style={{ fontSize: 12 }}>
            First time? Reach this page via SSH tunnel: <code>ssh -L 8090:127.0.0.1:8090 user@server</code>,
            then create the account and optionally set an admin domain in Settings.
          </p>
        )}
      </form>
    </div>
  );
}

export default function App() {
  const [user, setUser] = useState(null);
  const [needsBootstrap, setNeedsBootstrap] = useState(false);
  const [booted, setBooted] = useState(false);
  const [page, setPage] = useState('dashboard');

  async function refreshSession() {
    try {
      const me = await loadMe();
      setUser(me.username);
    } catch {
      setUser(null);
    }
  }

  useEffect(() => {
    (async () => {
      try {
        const st = await api('/api/setup-status');
        setNeedsBootstrap(!!st.needs_bootstrap);
        if (!st.needs_bootstrap) await refreshSession();
      } catch {
        setNeedsBootstrap(false);
      } finally {
        setBooted(true);
      }
    })();
  }, []);

  async function onAuthSuccess() {
    setNeedsBootstrap(false);
    await refreshSession();
  }

  async function logout() {
    try {
      await api('/api/auth/logout', { method: 'POST' });
    } catch {
      /* ignore */
    }
    setCSRF(null);
    setUser(null);
  }

  if (!booted) return <div className="auth-wrap"><p className="muted">Loading…</p></div>;
  if (!user) return <AuthCard needsBootstrap={needsBootstrap} onSuccess={onAuthSuccess} />;

  return (
    <div>
      <header className="topbar">
        <div className="brand">
          Caddy <span>GUI</span>
        </div>
        <nav className="nav">
          {TABS.map((t) => (
            <button
              key={t.id}
              className={page === t.id ? 'active' : ''}
              onClick={() => setPage(t.id)}
            >
              {t.label}
            </button>
          ))}
        </nav>
        <div className="userbox">
          <span className="mono">{user}</span>
          <button className="btn small" onClick={logout}>Logout</button>
        </div>
      </header>
      <main className="main">
        {page === 'dashboard' && <Dashboard />}
        {page === 'vhosts' && <VHosts />}
        {page === 'certificates' && <Certificates />}
        {page === 'service' && <Service />}
        {page === 'logs' && <Logs />}
        {page === 'backup' && <Backup />}
        {page === 'settings' && <Settings />}
      </main>
    </div>
  );
}
