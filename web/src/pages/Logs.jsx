import { useCallback, useEffect, useRef, useState } from 'react';
import { api } from '../api';

export default function Logs() {
  const [lines, setLines] = useState([]);
  const [mode, setMode] = useState('journal'); // journal | access
  const [vhostId, setVhostId] = useState('');
  const [vhosts, setVhosts] = useState([]);
  const [streaming, setStreaming] = useState(false);
  const [error, setError] = useState('');
  const [warning, setWarning] = useState('');
  const esRef = useRef(null);
  const viewRef = useRef(null);

  useEffect(() => {
    api('/api/vhosts')
      .then((d) => setVhosts(d.vhosts || []))
      .catch(() => {});
    return () => stopStream();
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (viewRef.current) viewRef.current.scrollTop = viewRef.current.scrollHeight;
  }, [lines]);

  const loadSnapshot = useCallback(async () => {
    stopStream();
    setError('');
    setWarning('');
    try {
      const q =
        mode === 'access' && vhostId
          ? `/api/logs?lines=300&vhost_id=${vhostId}`
          : '/api/logs?lines=300';
      const data = await api(q);
      setLines(data.lines || []);
      if (data.warning) setWarning(data.warning);
    } catch (e) {
      setError(e.message);
    }
  }, [mode, vhostId]);

  useEffect(() => {
    loadSnapshot();
  }, [loadSnapshot]);

  function stopStream() {
    if (esRef.current) {
      esRef.current.close();
      esRef.current = null;
    }
    setStreaming(false);
  }

  function startStream() {
    stopStream();
    const es = new EventSource('/api/logs/stream');
    esRef.current = es;
    setStreaming(true);
    es.onmessage = (e) => {
      setLines((prev) => [...prev.slice(-800), e.data]);
    };
    es.onerror = () => {
      stopStream();
      setWarning('Log stream ended (journalctl unavailable or disconnected).');
    };
  }

  return (
    <div>
      <h1>Logs</h1>
      <p className="subtitle">Caddy journal (systemd) or per-vhost access logs.</p>

      {error && <div className="alert error">{error}</div>}
      {warning && <div className="alert warn">{warning}</div>}

      <div className="panel">
        <div className="row-between mb">
          <div className="btn-row">
            <button className={`btn ${mode === 'journal' ? 'primary' : ''}`} onClick={() => setMode('journal')}>
              Service journal
            </button>
            <button className={`btn ${mode === 'access' ? 'primary' : ''}`} onClick={() => setMode('access')}>
              Access log
            </button>
            {mode === 'access' && (
              <select
                value={vhostId}
                onChange={(e) => setVhostId(e.target.value)}
                style={{ background: 'var(--bg)', color: 'var(--text)', border: '1px solid var(--border)', borderRadius: 6, padding: '7px 10px' }}
              >
                <option value="">Select vhost…</option>
                {vhosts.map((v) => (
                  <option key={v.id} value={v.id}>
                    {(v.domains || []).join(', ')}
                  </option>
                ))}
              </select>
            )}
          </div>
          <div className="btn-row">
            <button className="btn" onClick={loadSnapshot}>Reload</button>
            {mode === 'journal' &&
              (streaming ? (
                <button className="btn danger" onClick={stopStream}>Stop streaming</button>
              ) : (
                <button className="btn primary" onClick={startStream}>Start streaming</button>
              ))}
          </div>
        </div>
        <pre className="log-view" ref={viewRef}>
          {lines.length ? lines.join('\n') : mode === 'access' && !vhostId ? 'Select a vhost to view its access log.' : 'No log lines.'}
        </pre>
        {streaming && <p className="muted mt">Streaming live from journalctl -u caddy -f …</p>}
      </div>
    </div>
  );
}
