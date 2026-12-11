import { useCallback, useEffect, useState } from 'react';
import { api } from '../api';

const emptyForm = {
  name: '',
  source: 'upload',
  cert_pem: '',
  key_pem: '',
  cert_path: '',
  key_path: '',
};

function daysLeft(iso) {
  if (!iso) return null;
  const ms = new Date(iso).getTime() - Date.now();
  return Math.floor(ms / 86400000);
}

function ValidityBadge({ cert }) {
  const d = daysLeft(cert.not_after);
  const until = cert.not_after ? cert.not_after.slice(0, 10) : '?';
  if (d === null) return <span className="badge warn">unknown expiry</span>;
  if (d < 0) return <span className="badge bad">expired {until}</span>;
  if (d <= 30) return <span className="badge warn">{d}d left · {until}</span>;
  return <span className="badge ok">{d} days · {until}</span>;
}

export default function Certificates() {
  const [certs, setCerts] = useState([]);
  const [vhosts, setVhosts] = useState([]);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [editing, setEditing] = useState(null); // cert | 'new' | null
  const [form, setForm] = useState(emptyForm);
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    try {
      const [c, v] = await Promise.all([api('/api/certificates'), api('/api/vhosts')]);
      setCerts(c.certificates || []);
      setVhosts(v.vhosts || []);
    } catch (e) {
      setError(e.message);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  function usedBy(certId) {
    return vhosts.filter((v) => v.cert_id === certId);
  }

  async function submit(e) {
    e.preventDefault();
    setSaving(true);
    setError('');
    setNotice('');
    try {
      const payload = { ...form };
      let res;
      if (editing === 'new') {
        res = await api('/api/certificates', { method: 'POST', body: payload });
        setNotice('Certificate added. Assign it to a vhost with TLS mode = Custom.');
      } else {
        res = await api(`/api/certificates/${editing.id}`, { method: 'PUT', body: payload });
        setNotice(res.applied === false ? `Certificate updated, but re-apply failed:\n${res.apply_error || ''}` : 'Certificate updated and re-applied.');
      }
      setEditing(null);
      await load();
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  }

  async function remove(cert) {
    if (!confirm(`Delete certificate for ${(cert.domains || []).join(', ') || cert.name}? This cannot be undone.`)) return;
    setError('');
    setNotice('');
    try {
      await api(`/api/certificates/${cert.id}`, { method: 'DELETE' });
      setNotice('Certificate deleted.');
      await load();
    } catch (err) {
      setError(err.message);
    }
  }

  if (editing !== null) {
    return (
      <div>
        <h1>{editing === 'new' ? 'Add certificate' : 'Edit certificate'}</h1>
        <p className="subtitle">
          For a Cloudflare Origin Certificate: create it in Cloudflare (SSL/TLS → Origin Server), then
          paste the certificate and private key PEM here — or point to files already on this server.
        </p>
        {error && <div className="alert error">{error}</div>}
        <form className="panel" onSubmit={submit}>
          <div className="form-grid">
            <div className="field">
              <label>Name (optional)</label>
              <input type="text" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="Cloudflare Origin — example.com" />
            </div>
            <div className="field">
              <label>Source</label>
              <select value={form.source} onChange={(e) => setForm({ ...form, source: e.target.value })}>
                <option value="upload">Paste PEM (stored by Caddy GUI)</option>
                <option value="path">Files already on this server (absolute paths)</option>
              </select>
            </div>
          </div>
          {form.source === 'upload' ? (
            <>
              <div className="field">
                <label>Certificate PEM</label>
                <textarea value={form.cert_pem} onChange={(e) => setForm({ ...form, cert_pem: e.target.value })} required placeholder="-----BEGIN CERTIFICATE-----" style={{ minHeight: 130 }} />
              </div>
              <div className="field">
                <label>Private key PEM</label>
                <textarea value={form.key_pem} onChange={(e) => setForm({ ...form, key_pem: e.target.value })} required placeholder="-----BEGIN PRIVATE KEY-----" style={{ minHeight: 130 }} />
                <div className="hint">The key is written to a root-owned file readable by the caddy user, and is never shown again in the UI or API.</div>
              </div>
            </>
          ) : (
            <>
              <div className="field">
                <label>Certificate file path</label>
                <input type="text" value={form.cert_path} onChange={(e) => setForm({ ...form, cert_path: e.target.value })} required placeholder="/etc/ssl/example.com.crt" />
              </div>
              <div className="field">
                <label>Private key file path</label>
                <input type="text" value={form.key_path} onChange={(e) => setForm({ ...form, key_path: e.target.value })} required placeholder="/etc/ssl/example.com.key" />
                <div className="hint">Must be readable by the user Caddy runs as (usually `caddy`).</div>
              </div>
            </>
          )}
          <div className="btn-row">
            <button className="btn primary" type="submit" disabled={saving}>{saving ? 'Saving…' : 'Save certificate'}</button>
            <button className="btn" type="button" onClick={() => setEditing(null)}>Cancel</button>
          </div>
        </form>
      </div>
    );
  }

  return (
    <div>
      <div className="row-between mb">
        <div>
          <h1>Certificate holder</h1>
          <p className="subtitle" style={{ marginBottom: 0 }}>Third-party certificates (e.g. Cloudflare Origin CA) reused across vhosts.</p>
        </div>
        <button
          className="btn primary"
          onClick={() => {
            setForm(emptyForm);
            setEditing('new');
            setError('');
          }}
        >
          + Add certificate
        </button>
      </div>

      {error && <div className="alert error">{error}</div>}
      {notice && <div className="alert warn">{notice}</div>}

      <div className="panel" style={{ padding: 0, overflow: 'hidden' }}>
        <table>
          <thead>
            <tr>
              <th>Domains (SANs)</th>
              <th>Validity</th>
              <th>Issuer</th>
              <th>Source</th>
              <th>Used by</th>
              <th style={{ width: 160 }}>Actions</th>
            </tr>
          </thead>
          <tbody>
            {certs.map((c) => {
              const users = usedBy(c.id);
              return (
                <tr key={c.id}>
                  <td>
                    <div className="mono">{(c.domains || []).join(', ') || '—'}</div>
                    {c.name && <div className="muted">{c.name}</div>}
                  </td>
                  <td><ValidityBadge cert={c} /></td>
                  <td>{c.issuer || '—'}</td>
                  <td><span className="badge info">{c.source}</span></td>
                  <td className="mono">
                    {users.length ? users.map((v) => (v.domains || []).join(', ')).join(' · ') : <span className="muted">not deployed</span>}
                  </td>
                  <td>
                    <div className="btn-row">
                      <button
                        className="btn small"
                        onClick={() => {
                          setForm({
                            name: c.name || '',
                            source: c.source || 'upload',
                            cert_pem: '',
                            key_pem: '',
                            cert_path: c.source === 'path' ? c.cert_path : '',
                            key_path: c.source === 'path' ? c.key_path : '',
                          });
                          setEditing(c);
                          setError('');
                        }}
                      >
                        Edit
                      </button>
                      <button className="btn small danger" onClick={() => remove(c)}>Delete</button>
                    </div>
                  </td>
                </tr>
              );
            })}
            {certs.length === 0 && (
              <tr>
                <td colSpan={6} className="muted">
                  No certificates yet. Add one here, then set a vhost&apos;s TLS mode to “Custom certificate” to deploy it.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
