import { useEffect, useState } from 'react';
import { api } from '../api';

export default function Settings() {
  const [settings, setSettings] = useState({});
  const [autoUpdatedAt, setAutoUpdatedAt] = useState('');
  const [form, setForm] = useState({
    tls_email: '',
    admin_domain: '',
    admin_basic_auth: true,
    trusted_proxies_manual: '',
    trusted_proxies_auto: '',
  });
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [updatingProxies, setUpdatingProxies] = useState(false);
  const [pw, setPw] = useState({ current: '', next: '' });

  useEffect(() => {
    api('/api/settings')
      .then((d) => {
        const s = d.settings || {};
        setSettings(s);
        setAutoUpdatedAt(s.trusted_proxies_auto_updated_at || '');
        setForm({
          tls_email: s.tls_email || '',
          admin_domain: s.admin_domain || '',
          admin_basic_auth: s.admin_basic_auth !== '0',
          trusted_proxies_manual: s.trusted_proxies_manual || '',
          trusted_proxies_auto: s.trusted_proxies_auto || '',
        });
      })
      .catch((e) => setError(e.message));
  }, []);

  async function saveSettings(e) {
    e.preventDefault();
    setError('');
    setNotice('');
    try {
      const res = await api('/api/settings', {
        method: 'PUT',
        body: {
          tls_email: form.tls_email,
          admin_domain: form.admin_domain,
          admin_basic_auth: form.admin_basic_auth,
          trusted_proxies_manual: form.trusted_proxies_manual,
          trusted_proxies_auto: form.trusted_proxies_auto,
        },
      });
      setSettings(res.settings || {});
      if (res.applied === false) {
        setNotice(`Settings saved, but NOT applied:\n${res.apply_error || ''}`);
      } else {
        setNotice('Settings saved and applied.');
      }
    } catch (err) {
      setError(err.message);
    }
  }

  async function updateCloudflareProxies() {
    setError('');
    setNotice('');
    setUpdatingProxies(true);
    try {
      const res = await api('/api/settings/trusted-proxies/update', { method: 'POST' });
      const s = res.settings || {};
      setSettings(s);
      setForm((f) => ({ ...f, trusted_proxies_auto: s.trusted_proxies_auto || '' }));
      setAutoUpdatedAt(s.trusted_proxies_auto_updated_at || '');
      if (res.applied === false) {
        setNotice(`Cloudflare proxies saved, but NOT applied:\n${res.apply_error || ''}`);
      } else {
        setNotice(`Updated ${res.count} Cloudflare IP ranges and applied.`);
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setUpdatingProxies(false);
    }
  }

  async function changePassword(e) {
    e.preventDefault();
    setError('');
    setNotice('');
    try {
      const res = await api('/api/auth/change-password', {
        method: 'POST',
        body: { current_password: pw.current, new_password: pw.next },
      });
      setPw({ current: '', next: '' });
      if (res.apply_error) {
        setNotice(`Password changed, but re-apply failed:\n${res.apply_error}`);
      } else {
        setNotice('Password changed.');
      }
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <div>
      <h1>Settings</h1>
      <p className="subtitle">Global Caddy options and the GUI admin account.</p>

      {error && <div className="alert error">{error}</div>}
      {notice && <div className="alert warn">{notice}</div>}

      <form className="panel" onSubmit={saveSettings}>
        <h2>Caddy global</h2>
        <div className="field">
          <label>TLS email (Let&apos;s Encrypt contact)</label>
          <input type="text" value={form.tls_email} onChange={(e) => setForm({ ...form, tls_email: e.target.value })} placeholder="you@example.com" />
        </div>
        <div className="field">
          <label>GUI admin domain</label>
          <input type="text" value={form.admin_domain} onChange={(e) => setForm({ ...form, admin_domain: e.target.value })} placeholder="admin.example.com" />
          <div className="hint">
            When set, Caddy serves a protected vhost (admin.example.com) that reverse-proxies to this
            GUI on loopback — you can then manage everything over HTTPS without SSH. Leave empty to disable.
            The domain must resolve to this server and must not collide with a managed vhost.
          </div>
        </div>
        <label className="checkbox-row">
          <input type="checkbox" checked={form.admin_basic_auth} onChange={(e) => setForm({ ...form, admin_basic_auth: e.target.checked })} />
          Also require Caddy Basic Auth (same username/password) on the admin domain
        </label>

        <h2 className="mt">Trusted proxies</h2>
        <p className="hint" style={{ marginTop: 0 }}>
          Combined into the global <span className="mono">servers.trusted_proxies static</span> list
          for the rendered Caddyfile. Duplicates are ignored.
        </p>
        <div className="field">
          <label>Manual (CIDR or IP, space/newline separated)</label>
          <textarea
            value={form.trusted_proxies_manual}
            onChange={(e) => setForm({ ...form, trusted_proxies_manual: e.target.value })}
            placeholder="173.245.48.0/20 103.21.244.0/22"
            rows={3}
          />
          <div className="hint">Always included in trusted_proxies. Edit freely and click Save settings.</div>
        </div>
        <div className="field">
          <label>Auto — Cloudflare IP ranges (IPv4 + IPv6)</label>
          <textarea
            value={form.trusted_proxies_auto}
            onChange={(e) => setForm({ ...form, trusted_proxies_auto: e.target.value })}
            placeholder="2400:cb00::/32 2606:4700::/32 ..."
            rows={6}
          />
          <div className="hint">
            Fetched from <span className="mono">https://www.cloudflare.com/ips-v4/</span> and{' '}
            <span className="mono">https://www.cloudflare.com/ips-v6/</span>. The button below overwrites
            this list with the latest ranges and re-applies the Caddyfile.
            {autoUpdatedAt ? ` Last updated: ${autoUpdatedAt}` : ' Not updated yet.'}
          </div>
          <div className="btn-row" style={{ marginTop: 8 }}>
            <button className="btn" type="button" onClick={updateCloudflareProxies} disabled={updatingProxies}>
              {updatingProxies ? 'Updating…' : 'Update from Cloudflare'}
            </button>
          </div>
        </div>

        <div className="btn-row mt">
          <button className="btn primary" type="submit">Save settings</button>
        </div>
        {Object.keys(settings).length > 0 && (
          <p className="muted mt mono" style={{ fontSize: 12 }}>
            Current stored: {JSON.stringify(settings)}
          </p>
        )}
      </form>

      <form className="panel" onSubmit={changePassword}>
        <h2>Change admin password</h2>
        <div className="form-grid">
          <div className="field">
            <label>Current password</label>
            <input type="password" value={pw.current} onChange={(e) => setPw({ ...pw, current: e.target.value })} required />
          </div>
          <div className="field">
            <label>New password (min. 8 characters)</label>
            <input type="password" value={pw.next} onChange={(e) => setPw({ ...pw, next: e.target.value })} required />
          </div>
        </div>
        <div className="btn-row">
          <button className="btn primary" type="submit">Change password</button>
        </div>
      </form>
    </div>
  );
}
