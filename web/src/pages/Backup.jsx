import { useState } from 'react';
import { apiForm } from '../api';
import JobLog from '../components/JobLog';

export default function Backup() {
  const [downloading, setDownloading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [file, setFile] = useState(null);
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [activeJobId, setActiveJobId] = useState(null);
  const [fileInputKey, setFileInputKey] = useState(0);

  async function downloadBackup() {
    setDownloading(true);
    setError('');
    setNotice('');
    try {
      const res = await fetch('/api/backup/download', { credentials: 'same-origin' });
      if (!res.ok) {
        let msg = `Download failed (${res.status})`;
        try {
          const data = await res.json();
          if (data && data.error && data.error.message) msg = data.error.message;
        } catch {
          /* keep status message */
        }
        throw new Error(msg);
      }
      const blob = await res.blob();
      const cd = res.headers.get('Content-Disposition') || '';
      const match = /filename="([^"]+)"/.exec(cd);
      const filename = match ? match[1] : 'caddy-gui-backup.tar.gz';
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setNotice(`Backup downloaded: ${filename}`);
    } catch (e) {
      setError(e.message);
    } finally {
      setDownloading(false);
    }
  }

  async function submitRestore(e) {
    e.preventDefault();
    if (!file) {
      setError('Choose a backup file first.');
      return;
    }
    if (
      !confirm(
        'Restore from this backup?\n\nVhosts, certificates and settings will be replaced by the backup. Your current admin account and login session are kept. A pre-restore backup is created automatically and rolled back on failure.'
      )
    ) {
      return;
    }
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const formData = new FormData();
      formData.append('file', file);
      formData.append('password', password);
      const res = await apiForm('/api/backup/restore', formData);
      setActiveJobId(res.job_id);
      setNotice(`Job #${res.job_id} (${res.type}) started.`);
      setPassword('');
      setFile(null);
      setFileInputKey((k) => k + 1);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  function onRestoreDone(job) {
    setNotice(`Job #${job.id} finished: ${job.status}${job.error ? ' — ' + job.error : ''}`);
  }

  return (
    <div>
      <h1>Backup &amp; Restore</h1>
      <p className="subtitle">
        Export or restore vhosts, certificates and global settings as a single archive.
      </p>

      {error && <div className="alert error">{error}</div>}
      {notice && <div className="alert warn">{notice}</div>}

      <div className="panel">
        <h2>Download backup</h2>
        <p className="muted">
          The archive contains the SQLite database snapshot (vhosts, certificate metadata,
          settings, admin account), uploaded certificate files, and the current Caddyfile
          snapshot. Login sessions and job history are not included. Keep the file private — it
          contains password hashes and private keys.
        </p>
        <div className="btn-row mt">
          <button className="btn primary" disabled={downloading} onClick={downloadBackup}>
            {downloading ? 'Preparing…' : 'Download backup (.tar.gz)'}
          </button>
        </div>
      </div>

      <div className="panel">
        <h2>Restore from backup</h2>
        <p className="muted">
          The archive is validated before anything changes: database integrity, certificate files,
          Caddyfile render, and <span className="mono">caddy validate</span>. Restore keeps the
          current admin account and login session, creates an automatic pre-restore backup, and
          rolls back if applying the restored configuration fails.
        </p>
        <form onSubmit={submitRestore}>
          <div className="field mt">
            <label>Backup file (.tar.gz)</label>
            <input
              key={fileInputKey}
              type="file"
              accept=".tar.gz,application/gzip,application/x-gzip"
              onChange={(e) => setFile(e.target.files && e.target.files[0] ? e.target.files[0] : null)}
              required
            />
          </div>
          <div className="field">
            <label>Current admin password (confirmation)</label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
              autoComplete="current-password"
            />
          </div>
          <div className="btn-row">
            <button className="btn primary" type="submit" disabled={busy}>
              {busy ? 'Starting…' : 'Restore from backup'}
            </button>
          </div>
        </form>
      </div>

      {activeJobId && (
        <div className="panel">
          <h2>Restore job #{activeJobId} output</h2>
          <JobLog jobId={activeJobId} onDone={onRestoreDone} />
        </div>
      )}
    </div>
  );
}
