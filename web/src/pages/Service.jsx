import { useCallback, useEffect, useState } from 'react';
import { api } from '../api';
import JobLog from '../components/JobLog';

export default function Service() {
  const [det, setDet] = useState(null);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [updateInfo, setUpdateInfo] = useState(null);
  const [wafRelease, setWafRelease] = useState(null);
  const [wafInfo, setWafInfo] = useState(null);
  const [wafVersion, setWafVersion] = useState('');
  const [checking, setChecking] = useState(false);
  const [wafChecking, setWafChecking] = useState(false);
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
      setWafRelease(st.waf_release || null);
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

  async function checkWAFRelease(silent = false) {
    setWafChecking(true);
    if (!silent) setError('');
    try {
      setWafInfo(await api('/api/service/check-waf-update'));
    } catch (e) {
      if (!silent) setError(e.message);
    } finally {
      setWafChecking(false);
    }
  }

  function onJobDone(job) {
    setNotice(`Job #${job.id} finished: ${job.status}${job.error ? ' — ' + job.error : ''}`);
    load();
    if (wafInfo) checkWAFRelease(true);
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
                  det.has_coraza
                    ? 'WARNING: upgrading to stock Caddy will REMOVE the Coraza WAF plugin. Use the prebuilt WAF binary update in the Coraza WAF panel instead. Continue with stock Caddy upgrade anyway?'
                    : 'Upgrade Caddy now? The current binary and Caddyfile are backed up and rolled back automatically on failure.'
                )
              }
            >
              Upgrade now
            </button>
          </div>
        )}
        {det.has_coraza && (
          <p className="muted mt">
            <span className="badge warn">Coraza installed</span> A stock Caddy upgrade removes the WAF
            plugin. Use <strong>Update/Install prebuilt WAF binary</strong> in the Coraza WAF panel to
            update Caddy and Coraza together.
          </p>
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
        <h2>Coraza WAF</h2>
        <p className="muted">
          Stock Caddy from apt does not include Coraza. The recommended path downloads the prebuilt
          Caddy + Coraza binary from GitHub Releases (no compiler needed, safe for small VPS).
          Local rebuild with xcaddy is kept as a fallback and compiles on this server, which can take
          a few minutes and saturate CPU/RAM. Every install backs up the old binary and restores it if
          the new one fails its health check.
        </p>
        <p className="muted mt">
          Current binary:{' '}
          <span className="mono">
            {det.has_coraza
              ? wafRelease?.version
                ? `release ${wafRelease.version}`
                : 'custom build (untracked)'
              : 'not installed (stock Caddy)'}
          </span>
          {wafRelease?.version && (
            <>
              {' '}· Caddy <span className="mono">{wafRelease.caddy_version || det.version || '?'}</span> · Coraza{' '}
              <span className="mono">{wafRelease.coraza_version || '?'}</span>
            </>
          )}
        </p>
        <div className="btn-row mt">
          <button className="btn" disabled={wafChecking} onClick={() => checkWAFRelease()}>
            {wafChecking ? 'Checking…' : 'Check WAF release'}
          </button>
          <input
            type="text"
            placeholder="Release tag (optional, e.g. v1.0)"
            value={wafVersion}
            onChange={(e) => setWafVersion(e.target.value)}
            style={{ maxWidth: 260 }}
          />
          <button
            className="btn primary"
            disabled={busy}
            onClick={() => {
              const body = wafVersion.trim() ? { version: wafVersion.trim() } : {};
              start(
                '/api/service/update-waf',
                body,
                'Download the prebuilt Caddy + Coraza WAF binary from GitHub Release and activate it? The current binary is backed up and rolled back automatically on failure.'
              );
            }}
          >
            {!det.has_coraza
              ? wafInfo?.latest
                ? `Install prebuilt WAF ${wafInfo.latest}`
                : 'Install prebuilt WAF binary'
              : wafInfo?.update_available
                ? `Update WAF binary to ${wafInfo.latest}`
                : wafRelease?.version
                  ? 'Reinstall prebuilt WAF binary'
                  : 'Replace with prebuilt WAF binary'}
          </button>
        </div>
        {wafInfo && (
          <p className="muted mt">
            Installed:{' '}
            <span className="mono">
              {wafInfo.source === 'release'
                ? wafInfo.current
                : wafInfo.source === 'custom'
                  ? 'custom build'
                  : 'none'}
            </span>{' '}
            · Latest release: <span className="mono">{wafInfo.latest || '—'}</span>{' '}
            {wafInfo.update_available ? (
              <span className="badge warn">update available</span>
            ) : (
              wafInfo.source === 'release' &&
              wafInfo.current === wafInfo.latest && <span className="badge ok">up to date</span>
            )}
            {(wafInfo.latest_caddy_version || wafInfo.latest_coraza_version) && (
              <>
                {' '}· Bundled: Caddy <span className="mono">{wafInfo.latest_caddy_version || '?'}</span>,
                Coraza <span className="mono">{wafInfo.latest_coraza_version || '?'}</span>
              </>
            )}
            {wafInfo.repo && (
              <>
                {' '}· Repo: <span className="mono">{wafInfo.repo}</span>
              </>
            )}
          </p>
        )}
        <div className="btn-row mt">
          <button
            className="btn"
            disabled={busy}
            onClick={() =>
              start(
                '/api/service/build-waf',
                {},
                'Rebuild locally with xcaddy? This compiles Caddy + Coraza on this server and can saturate CPU/RAM for several minutes. Prefer the prebuilt download above on small VPS. Continue?'
              )
            }
          >
            {det.has_coraza ? 'Rebuild locally (xcaddy, fallback)' : 'Build locally with xcaddy (fallback)'}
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
