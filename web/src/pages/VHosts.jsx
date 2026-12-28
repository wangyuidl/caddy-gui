import { useCallback, useEffect, useMemo, useState } from 'react';
import { api } from '../api';

const VHOST_SORT_KEY = 'caddy-gui.vhosts.sort';
const VHOST_SORT_MODES = ['default', 'domain-asc', 'domain-desc'];

function loadSortMode() {
  try {
    const saved = localStorage.getItem(VHOST_SORT_KEY);
    return VHOST_SORT_MODES.includes(saved) ? saved : 'default';
  } catch {
    return 'default';
  }
}

const emptyForm = {
  name: '',
  domainsText: '',
  upstreamsText: '',
  tls_mode: 'auto',
  cert_id: '',
  enabled: true,
  waf_enabled: false,
  waf_mode: 'blocking',
  headersText: '',
  proxyHeadersText: '',
  notes: '',
};

function toForm(v) {
  return {
    name: v.name || '',
    domainsText: (v.domains || []).join('\n'),
    upstreamsText: (v.upstreams || []).join('\n'),
    tls_mode: v.tls_mode || 'auto',
    cert_id: v.cert_id ? String(v.cert_id) : '',
    enabled: !!v.enabled,
    waf_enabled: !!v.waf_enabled,
    waf_mode: v.waf_mode || 'blocking',
    headersText: Object.entries(v.headers || {})
      .map(([k, val]) => `${k}: ${val}`)
      .join('\n'),
    proxyHeadersText: Object.entries(v.proxy_headers || {})
      .map(([k, val]) => `${k}: ${val}`)
      .join('\n'),
    notes: v.notes || '',
  };
}

function parseHeaderLines(text) {
  const out = {};
  for (const line of text.split('\n')) {
    const idx = line.indexOf(':');
    if (idx > 0) out[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
  }
  return out;
}

function toPayload(f) {
  const headers = parseHeaderLines(f.headersText);
  const proxy_headers = parseHeaderLines(f.proxyHeadersText);
  return {
    name: f.name.trim(),
    domains: f.domainsText.split(/[\n,]/).map((s) => s.trim()).filter(Boolean),
    upstreams: f.upstreamsText.split('\n').map((s) => s.trim()).filter(Boolean),
    tls_mode: f.tls_mode,
    cert_id: f.tls_mode === 'custom' && f.cert_id ? Number(f.cert_id) : null,
    enabled: f.enabled,
    waf_enabled: f.waf_enabled,
    waf_mode: f.waf_mode,
    headers,
    proxy_headers,
    notes: f.notes.trim(),
  };
}

export default function VHosts() {
  const [vhosts, setVhosts] = useState([]);
  const [certs, setCerts] = useState([]);
  const [hasCoraza, setHasCoraza] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [editing, setEditing] = useState(null); // vhost | 'new' | null
  const [form, setForm] = useState(emptyForm);
  const [saving, setSaving] = useState(false);
  // Inline upstream quick-edit state (does not open the full edit form).
  const [upstreamEditId, setUpstreamEditId] = useState(null);
  const [upstreamDraft, setUpstreamDraft] = useState('');
  const [savingUpstream, setSavingUpstream] = useState(false);
  const [sortMode, setSortMode] = useState(loadSortMode);

  useEffect(() => {
    try {
      localStorage.setItem(VHOST_SORT_KEY, sortMode);
    } catch {
      // Ignore storage failures (e.g. private browsing); sorting still works.
    }
  }, [sortMode]);

  const sortedVhosts = useMemo(() => {
    if (sortMode === 'default') return vhosts;
    const dir = sortMode === 'domain-desc' ? -1 : 1;
    const keyOf = (v) => {
      const domains = v.domains && v.domains.length ? v.domains.join(', ') : v.name || '';
      return domains.toLocaleLowerCase();
    };
    return [...vhosts].sort((a, b) => {
      const cmp = keyOf(a).localeCompare(keyOf(b), undefined, { numeric: true, sensitivity: 'base' });
      if (cmp !== 0) return cmp * dir;
      return a.id - b.id;
    });
  }, [vhosts, sortMode]);

  const load = useCallback(async () => {
    try {
      const [v, st, certData] = await Promise.all([api('/api/vhosts'), api('/api/status'), api('/api/certificates')]);
      setVhosts(v.vhosts || []);
      setCerts(certData.certificates || []);
      setHasCoraza(!!(st.caddy && st.caddy.has_coraza));
    } catch (e) {
      setError(e.message);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  function handleApplyResult(res, action) {
    if (res.applied === false) {
      setNotice(`${action} saved, but NOT applied to Caddy yet:\n${res.apply_error || ''}`);
    } else {
      setNotice(`${action} saved and applied (Caddyfile validated + reloaded).`);
    }
  }

  async function submit(e) {
    e.preventDefault();
    setSaving(true);
    setError('');
    setNotice('');
    try {
      const payload = toPayload(form);
      let res;
      if (editing === 'new') {
        res = await api('/api/vhosts', { method: 'POST', body: payload });
      } else {
        res = await api(`/api/vhosts/${editing.id}`, { method: 'PUT', body: payload });
      }
      handleApplyResult(res, editing === 'new' ? 'Vhost' : 'Vhost');
      setEditing(null);
      await load();
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  }

  async function toggle(v) {
    setError('');
    try {
      const res = await api(`/api/vhosts/${v.id}/toggle`, {
        method: 'POST',
        body: { enabled: !v.enabled },
      });
      handleApplyResult(res, `Vhost ${v.enabled ? 'disabled' : 'enabled'}`);
      await load();
    } catch (err) {
      setError(err.message);
    }
  }

  async function remove(v) {
    if (!confirm(`Delete vhost ${v.domains.join(', ')}? This updates the Caddyfile and reloads Caddy.`)) return;
    setError('');
    try {
      const res = await api(`/api/vhosts/${v.id}`, { method: 'DELETE' });
      handleApplyResult(res, 'Vhost deleted');
      await load();
    } catch (err) {
      setError(err.message);
    }
  }

  function startUpstreamEdit(v) {
    setError('');
    setUpstreamEditId(v.id);
    setUpstreamDraft((v.upstreams || []).join('\n'));
  }

  function cancelUpstreamEdit() {
    setUpstreamEditId(null);
    setUpstreamDraft('');
  }

  async function saveUpstream(v) {
    const upstreams = upstreamDraft.split('\n').map((s) => s.trim()).filter(Boolean);
    if (upstreams.length === 0) {
      setError('Upstreams: at least one upstream (host:port) is required.');
      return;
    }
    setSavingUpstream(true);
    setError('');
    try {
      const res = await api(`/api/vhosts/${v.id}`, {
        method: 'PUT',
        body: {
          name: v.name || '',
          domains: v.domains || [],
          upstreams,
          tls_mode: v.tls_mode,
          cert_id: v.cert_id ?? null,
          enabled: v.enabled,
          waf_enabled: v.waf_enabled,
          waf_mode: v.waf_mode,
          headers: v.headers || {},
          proxy_headers: v.proxy_headers || {},
          notes: v.notes || '',
        },
      });
      handleApplyResult(res, 'Upstreams');
      cancelUpstreamEdit();
      await load();
    } catch (err) {
      setError(err.message);
    } finally {
      setSavingUpstream(false);
    }
  }

  async function reapply() {
    setError('');
    setNotice('');
    try {
      await api('/api/apply', { method: 'POST' });
      setNotice('Current configuration re-applied.');
    } catch (err) {
      setError(err.message);
    }
  }

  if (editing !== null) {
    return (
      <div>
        <h1>{editing === 'new' ? 'New vhost' : 'Edit vhost'}</h1>
        <p className="subtitle">Saving validates the generated Caddyfile before reloading Caddy.</p>
        {error && <div className="alert error">{error}</div>}
        {form.waf_enabled && !hasCoraza && (
          <div className="alert warn">
            The current Caddy binary does not include the Coraza plugin. Saving will store the
            vhost but applying will be blocked until you build a WAF binary on the Service page.
          </div>
        )}
        <form className="panel" onSubmit={submit}>
          <div className="form-grid">
            <div className="field">
              <label>Name (optional)</label>
              <input type="text" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
            </div>
            <div className="field">
              <label>TLS mode</label>
              <select value={form.tls_mode} onChange={(e) => setForm({ ...form, tls_mode: e.target.value })}>
                <option value="auto">Auto (Let's Encrypt)</option>
                <option value="internal">Internal CA</option>
                <option value="off">Off (plain HTTP)</option>
                <option value="custom">Custom certificate (e.g. Cloudflare Origin)</option>
              </select>
              {form.tls_mode === 'custom' && (
                <div className="hint" style={{ marginTop: 8 }}>
                  <select value={form.cert_id} onChange={(e) => setForm({ ...form, cert_id: e.target.value })} required>
                    <option value="">Select a certificate…</option>
                    {certs.map((c) => (
                      <option key={c.id} value={c.id}>
                        {(c.domains || []).join(', ') || c.name || `Certificate #${c.id}`}
                        {c.not_after ? ` (expires ${c.not_after.slice(0, 10)})` : ''}
                      </option>
                    ))}
                  </select>
                  {certs.length === 0 && (
                    <div className="hint">No certificates yet — add one on the Certificates page first.</div>
                  )}
                </div>
              )}
            </div>
          </div>
          <div className="field">
            <label>Domains (one per line, wildcards like *.example.com allowed)</label>
            <textarea value={form.domainsText} onChange={(e) => setForm({ ...form, domainsText: e.target.value })} required />
          </div>
          <div className="field">
            <label>Upstreams (one per line, host:port)</label>
            <textarea value={form.upstreamsText} onChange={(e) => setForm({ ...form, upstreamsText: e.target.value })} required placeholder="127.0.0.1:8080" />
          </div>
          <div className="form-grid">
            <div>
              <label className="checkbox-row">
                <input type="checkbox" checked={form.enabled} onChange={(e) => setForm({ ...form, enabled: e.target.checked })} />
                Enabled
              </label>
              <label className="checkbox-row">
                <input type="checkbox" checked={form.waf_enabled} onChange={(e) => setForm({ ...form, waf_enabled: e.target.checked })} />
                Coraza WAF
              </label>
            </div>
            <div className="field">
              <label>WAF mode</label>
              <select value={form.waf_mode} disabled={!form.waf_enabled} onChange={(e) => setForm({ ...form, waf_mode: e.target.value })}>
                <option value="blocking">Blocking (SecRuleEngine On)</option>
                <option value="detection">DetectionOnly (log only)</option>
              </select>
            </div>
          </div>
          <div className="field">
            <label>Extra response headers (one per line, "Name: value")</label>
            <textarea value={form.headersText} onChange={(e) => setForm({ ...form, headersText: e.target.value })} placeholder="X-Frame-Options: DENY" />
          </div>
          <div className="field">
            <label>Upstream request headers — reverse_proxy header_up (one per line, "Name: value")</label>
            <textarea
              value={form.proxyHeadersText}
              onChange={(e) => setForm({ ...form, proxyHeadersText: e.target.value })}
              placeholder={'X-Forwarded-Proto: https\nX-Forwarded-For: {http.request.header.CF-Connecting-IP}'}
            />
            <div className="hint">
              Sent to the upstream. Caddy placeholders like {'{http.request.header.CF-Connecting-IP}'} are allowed; no spaces in values.
            </div>
          </div>
          <div className="field">
            <label>Notes</label>
            <input type="text" value={form.notes} onChange={(e) => setForm({ ...form, notes: e.target.value })} />
          </div>
          <div className="btn-row">
            <button className="btn primary" type="submit" disabled={saving}>{saving ? 'Saving…' : 'Save'}</button>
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
          <h1>Vhosts</h1>
          <p className="subtitle" style={{ marginBottom: 0 }}>Reverse-proxy sites managed through the generated Caddyfile.</p>
        </div>
        <div className="btn-row">
          <button className="btn" onClick={reapply}>Re-apply config</button>
          <button
            className="btn primary"
            onClick={() => {
              setForm(emptyForm);
              setEditing('new');
              setError('');
            }}
          >
            + New vhost
          </button>
        </div>
      </div>

      {error && <div className="alert error">{error}</div>}
      {notice && <div className="alert warn">{notice}</div>}

      <div className="btn-row mb">
        <label htmlFor="vhost-sort" className="muted" style={{ fontSize: 12, textTransform: 'uppercase', letterSpacing: '0.05em' }}>
          Sort
        </label>
        <select
          id="vhost-sort"
          value={sortMode}
          onChange={(e) => setSortMode(e.target.value)}
          style={{
            background: 'var(--bg)',
            border: '1px solid var(--border)',
            borderRadius: 6,
            color: 'var(--text)',
            padding: '7px 10px',
            fontSize: 13,
          }}
        >
          <option value="default">Default (ID)</option>
          <option value="domain-asc">Domain A–Z</option>
          <option value="domain-desc">Domain Z–A</option>
        </select>
      </div>

      <div className="panel" style={{ padding: 0, overflow: 'hidden' }}>
        <table>
          <thead>
            <tr>
              <th>Domains</th>
              <th>Upstreams</th>
              <th>TLS</th>
              <th>WAF</th>
              <th>State</th>
              <th style={{ width: 190 }}>Actions</th>
            </tr>
          </thead>
          <tbody>
            {sortedVhosts.map((v) => (
              <tr key={v.id}>
                <td>
                  <div className="mono">{(v.domains || []).join(', ')}</div>
                  {v.name && <div className="muted">{v.name}</div>}
                </td>
                <td style={{ minWidth: 190 }}>
                  {upstreamEditId === v.id ? (
                    <div>
                      <textarea
                        className="mono"
                        rows={Math.max(2, upstreamDraft.split('\n').length)}
                        value={upstreamDraft}
                        disabled={savingUpstream}
                        autoFocus
                        onChange={(e) => setUpstreamDraft(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === 'Escape') cancelUpstreamEdit();
                        }}
                        placeholder="127.0.0.1:8080"
                        style={{
                          width: '100%',
                          background: 'var(--bg)',
                          border: '1px solid var(--accent)',
                          borderRadius: 6,
                          color: 'var(--text)',
                          padding: '7px 9px',
                          fontSize: 13,
                          resize: 'vertical',
                        }}
                      />
                      <div className="hint" style={{ margin: '4px 0 7px' }}>One upstream per line (host:port). Esc to cancel.</div>
                      <div className="btn-row">
                        <button className="btn small primary" disabled={savingUpstream} onClick={() => saveUpstream(v)}>
                          {savingUpstream ? 'Saving…' : 'Save'}
                        </button>
                        <button className="btn small" disabled={savingUpstream} onClick={cancelUpstreamEdit}>Cancel</button>
                      </div>
                    </div>
                  ) : (
                    <div className="row-between" style={{ alignItems: 'flex-start' }}>
                      <span className="mono">{(v.upstreams || []).join(', ')}</span>
                      <button className="btn small" title="Edit upstreams without opening the full form" onClick={() => startUpstreamEdit(v)}>
                        Edit
                      </button>
                    </div>
                  )}
                </td>
                <td>
                  <span className="badge info">{v.tls_mode}</span>
                  {v.tls_mode === 'custom' && (
                    <div className="muted mono" style={{ fontSize: 12, marginTop: 3 }}>
                      {(() => {
                        const c = certs.find((x) => x.id === v.cert_id);
                        return c ? (c.domains || []).join(', ') || c.name || `#${c.id}` : `#${v.cert_id}`;
                      })()}
                    </div>
                  )}
                </td>
                <td>
                  {v.waf_enabled ? (
                    <span className="badge ok">{v.waf_mode}</span>
                  ) : (
                    <span className="muted">off</span>
                  )}
                </td>
                <td>
                  {v.enabled ? <span className="badge ok">on</span> : <span className="badge bad">off</span>}
                </td>
                <td>
                  <div className="btn-row">
                    <button className="btn small" onClick={() => toggle(v)}>{v.enabled ? 'Disable' : 'Enable'}</button>
                    <button
                      className="btn small"
                      onClick={() => {
                        setForm(toForm(v));
                        setEditing(v);
                        setError('');
                      }}
                    >
                      Edit
                    </button>
                    <button className="btn small danger" onClick={() => remove(v)}>Delete</button>
                  </div>
                </td>
              </tr>
            ))}
            {vhosts.length === 0 && (
              <tr>
                <td colSpan={6} className="muted">No vhosts yet. Click “New vhost” to create the first reverse-proxy site.</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
