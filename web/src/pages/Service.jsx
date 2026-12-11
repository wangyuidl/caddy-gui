import { useCallback, useEffect, useState } from 'react';
import { api } from '../api';
import JobLog from '../components/JobLog';

export default function Service() {
  const [det, setDet] = useState(null);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [updateInfo, setUpdateInfo] = useState(null);
  const [checking, setChecking] = useState(false);
  const [jobs, setJobs] = useState([]);
  const [activeJobId, setActiveJobId] = useState(null);
  const [viewJobId, setViewJobId] = useState(null);
  const [targetVersion, setTargetVersion] = useState('');
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const [st, jb] = await Promise.all([
        api('/api/service/status'),
        api('/api/jobs?limit=15'),
      ]);
      setDet(st.caddy);
      setJobs(jb.jobs || []);
    } catch (e) {
      setError(e.message);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function start(path, body, confirmMsg) {
    if (confirmMsg && !confirm(confirmMsg)) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const res = await api(path, { method: 'POST', body });
      setActiveJobId(res.job_id);
      setViewJobId(null);
      setNotice(`Job #${res.job_id} (${res.type}) started.`);
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }

  async function checkUpdate() {
    setChecking(true);
    setError('');
    try {
      setUpdateInfo(await api('/api/service/check-update'));
    } catch (e) {
      setError(e.message);
    } finally {
      setChecking(false);
    }
  }

  function onJobDone(job) {
    setNotice(`Job #${job.id} finished: ${job.status}${job.error ? ' — ' + job.error : ''}`);
    load();
  }

  if (!det) return <p className="muted">Loading…</p>;

  return (
    <div>
      <h1>Caddy Service</h1>
      <p className="subtitle">Install, upgrade and custom-build (Coraza WAF) the local Caddy binary.</p>

      {error && <div className="alert error">{error}</div>}
      {notice && <div className="alert ok">{notice}</div>}

      <div className="panel">
        <h2>Current installation</h2>
        {det.installed ? (
          <>
            <p>
              <span className="badge ok">installed</span>{' '}
              <span className="mono">{det.version}</span>{' '}
              <span className="muted mono">{det.binary_path}</span>
            </p>
            <p className="muted">
              Service: <span className="mono">{det.service_active}</span> · OS: <span className="mono">{det.os_id || '?'}</span> ·{' '}
              Coraza plugin: <span className="mono">{det.has_coraza ? 'present' : 'absent'}</span> ·{' '}
              Running as root: <span className="mono">{det.running_as_root ? 'yes' : 'no'}</span>
            </p>
          </>
        ) : (
          <p>
            <span className="badge bad">not installed</span>{' '}
            <span className="muted">No caddy binary found in PATH. Install it below (requires root + Linux).</span>
          </p>
        )}

        {!det.installed && (
          <div className="btn-row mt">
            <button
              className="btn primary"
              disabled={busy}
              onClick={() => start('/api/service/install', {}, 'Install Caddy from the official apt repository? This runs apt-get on the server.')}
            >
              Install Caddy
            </button>
          </div>
        )}

        {det.installed && (
          <div className="btn-row mt">
            <button className="btn" disabled={checking} onClick={checkUpdate}>
              {checking ? 'Checking…' : 'Check for updates'}
            </button>
            <input
              type="text"
              placeholder="Target version (optional, e.g. 2.8.4)"
              value={targetVersion}
              onChange={(e) => setTargetVersion(e.target.value)}
              style={{ maxWidth: 260 }}
            />
            <button
              className="btn primary"
              disabled={busy}
              onClick={() =>
                start(
                  '/api/service/upgrade',
                  targetVersion ? { version: targetVersion } : {},
                  'Upgrade Caddy now? The current binary and Caddyfile are backed up and rolled back automatically on failure.'
                )
              }
            >
              Upgrade now
            </button>
          </div>
        )}
        {updateInfo && (
          <p className="muted mt">
            Current: <span className="mono">{updateInfo.current || '—'}</span> · Latest:{' '}
            <span className="mono">{updateInfo.latest || '—'}</span>{' '}
            {updateInfo.update_available ? (
              <span className="badge warn">update available</span>
            ) : (
              <span className="badge ok">up to date</span>
            )}
          </p>
        )}
      </div>

      <div className="panel">
        <h2>Coraza WAF build</h2>
        <p className="muted">
          Stock Caddy from apt does not include Coraza. Building a custom binary with xcaddy
          (Go toolchain is installed automatically if missing) takes a few minutes and runs as a
          background job. The old binary is backed up and restored if the new one fails its health check.
        </p>
        <div className="btn-row mt">
          <button
            className="btn primary"
            disabled={busy}
            onClick={() => start('/api/service/build-waf', {}, 'Build a custom Caddy binary with the Coraza WAF plugin and activate it?')}
          >
            {det.has_coraza ? 'Rebuild WAF binary' : 'Build Caddy with Coraza WAF'}
          </button>
        </div>
      </div>

      {activeJobId && (
        <div className="panel">
          <h2>Job #{activeJobId} output</h2>
          <JobLog jobId={activeJobId} onDone={onJobDone} />
        </div>
      )}

      {viewJobId && viewJobId !== activeJobId && (
        <div className="panel">
          <h2>Job #{viewJobId} output</h2>
          <JobLog jobId={viewJobId} onDone={onJobDone} />
        </div>
      )}

      <div className="panel">
        <h2>Job history</h2>
        <table>
          <thead>
            <tr><th>ID</th><th>Type</th><th>Status</th><th>Started</th><th>Finished</th><th></th></tr>
          </thead>
          <tbody>
            {jobs.map((j) => (
              <tr key={j.id}>
                <td className="mono">#{j.id}</td>
                <td className="mono">{j.type}</td>
                <td>
                  {j.status === 'success' && <span className="badge ok">success</span>}
                  {j.status === 'failed' && <span className="badge bad">failed</span>}
                  {j.status === 'running' && <span className="badge warn">running</span>}
                  {j.error && <div className="muted">{j.error}</div>}
                </td>
                <td className="mono">{j.started_at}</td>
                <td className="mono">{j.finished_at || '—'}</td>
                <td><button className="btn small" onClick={() => setViewJobId(j.id)}>View log</button></td>
              </tr>
            ))}
            {jobs.length === 0 && (
              <tr><td colSpan={6} className="muted">No jobs yet.</td></tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
