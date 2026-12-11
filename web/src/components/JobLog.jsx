import { useEffect, useRef, useState } from 'react';
import { api } from '../api';

// Streams a job's log via SSE and polls for completion.
export default function JobLog({ jobId, onDone }) {
  const [lines, setLines] = useState([]);
  const ref = useRef(null);
  const doneRef = useRef(false);

  useEffect(() => {
    setLines([]);
    doneRef.current = false;
    const es = new EventSource(`/api/jobs/${jobId}/stream`);
    es.onmessage = (e) => {
      setLines((prev) => [...prev.slice(-1500), e.data]);
    };
    es.onerror = () => es.close();

    const timer = setInterval(async () => {
      try {
        const { job } = await api(`/api/jobs/${jobId}`);
        if (job.status !== 'running' && !doneRef.current) {
          doneRef.current = true;
          clearInterval(timer);
          es.close();
          if (onDone) onDone(job);
        }
      } catch {
        /* keep polling */
      }
    }, 1500);

    return () => {
      es.close();
      clearInterval(timer);
    };
  }, [jobId]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (ref.current) ref.current.scrollTop = ref.current.scrollHeight;
  }, [lines]);

  return (
    <pre className="log-view" ref={ref}>
      {lines.length ? lines.join('\n') : 'Waiting for output…'}
    </pre>
  );
}
