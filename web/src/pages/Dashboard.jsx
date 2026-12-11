import { useCallback, useEffect, useState } from 'react';
import { api } from '../api';

export default function Dashboard() {
  const [data, setData] = useState(null);
  const [error, setError] = useState('');
  const [msg, setMsg] = useState('');
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      setData(await api('/api/status'));
      setError('');
    } catch (e) {
      setError(e.message);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function act(kind) {
    if (!confirm(`Are you sure you want to ${kind} the Caddy service?`)) return;
    setBusy(true);
    setMsg('');
    try {
      await api(`/api/service/${kind}`, { method: 'POST' });
      setMsg(`Caddy ${kind} OK.`);
      await load();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }

  if (error && !data) return <div className="alert error">{error}</div>;
  if (!data) return <p className="muted">Loading…</p>;

  const c = data.caddy;
  const warnings = [];
  if (!c.installed) warnings.push('Caddy is not installed yet. Go to the Service page to install it.');
  if (c.admin_api_exposed) warnings.push('WARNING: Caddyfile appears to expose the Admin API beyond localhost.');
  if (!c.admin_api_up && c.installed && c.service_active === 'active')
    warnings.push('Caddy service is active but its Admin API (localhost:2019) is not responding.');
  if (c.caddyfile_exists === false && c.installed)
    warnings.push('Managed Caddyfile does not exist yet — applying a vhost will create it.');

  return (
    <div>
      <h1>Dashboard</h1>
      <p className="subtitle">Local Caddy instance on this server.</p>

      {error && <div className="alert error">{error}</div>}
      {msg && <div className="alert ok">{msg}</div>}
      {warnings.map((w, i) => (
        <div className="alert warn" key={i}>{w}</div>
      ))}

      <div className="grid">
        <div className="panel">
          <div className="stat-label">Service</div>
          <div className="stat-value">
            {c.service_active === 'active' ? (
              <span className="badge ok">active</span>
            ) : (
              <span className="badge bad">{c.service_active}</span>
            )}
          </div>
          <div className="stat-sub">{c.binary_path || 'binary not found'}</div>
        </div>
        <div className="panel">
          <div className="stat-label">Version</div>
          <div className="stat-value">{c.version || '—'}</div>
          <div className="stat-sub">{c.has_coraza ? 'Coraza WAF plugin: present' : 'Coraza WAF plugin: absent'}</div>
        </div>
        <div className="panel">
          <div className="stat-label">Vhosts</div>
          <div className="stat-value">{data.vhosts.enabled} / {data.vhosts.total}</div>
          <div className="stat-sub">enabled · {data.vhosts.waf} with WAF</div>
        </div>
        <div className="panel">
          <div className="stat-label">Admin API</div>
          <div className="stat-value">
            {c.admin_api_up ? <span className="badge ok">localhost:2019 up</span> : <span className="badge bad">down</span>}
          </div>
          <div className="stat-sub">{c.running_as_root ? 'caddy-gui running as root' : 'caddy-gui NOT running as root — installs/upgrades will fail'}</div>
        </div>
      </div>

      <div className="panel">
        <h2>Service actions</h2>
        <div className="btn-row">
          <button className="btn" disabled={busy || !c.has_systemd} onClick={() => act('reload')}>Reload</button>
          <button className="btn" disabled={busy || !c.has_systemd} onClick={() => act('restart')}>Restart</button>
          <button className="btn" disabled={busy} onClick={load}>Refresh status</button>
        </div>
        <p className="muted mt">
          Reload applies the current Caddyfile without dropping connections. Use Restart after binary upgrades.
        </p>
      </div>
    </div>
  );
}
