import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { fetchJob, fetchJobResult, fetchModules } from '../api';

const FINISHED = ['success', 'partial', 'failed'];

/**
 * Load data with `loader` whenever `deps` change. Returns { data, error, loading, reload }.
 * While a new request runs, the previous data stays available.
 */
export function useApi(loader, deps) {
  const [state, setState] = useState({ data: null, error: null, request: null });
  const [version, setVersion] = useState(0);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const load = useCallback(loader, deps);
  const request = useMemo(() => ({ load, version }), [load, version]);

  useEffect(() => {
    let live = true;
    request.load()
      .then((data) => live && setState({ data, error: null, request }))
      .catch((error) => live && setState({ data: null, error, request }));
    return () => {
      live = false;
    };
  }, [request]);

  const loading = state.request !== request;
  return { data: state.data, error: loading ? null : state.error, loading, reload: () => setVersion((v) => v + 1) };
}

/** Whether a module can run on this server, and why not. */
export function useModule(name) {
  const modules = useApi(fetchModules, []);
  const entry = modules.data?.find((m) => m.name === name);
  return { loading: modules.loading, error: modules.error, available: entry?.available, reason: entry?.reason };
}

/**
 * Follow one job until it finishes, then load its result.
 * Returns { job, result, error, resultError }.
 */
export function useJob(jobId, intervalMs = 1500) {
  const [state, setState] = useState({ job: null, result: null, error: null, resultError: null });
  const timer = useRef(null);

  useEffect(() => {
    // Callers give each job its own component (key={jobId}), so state never belongs to another job
    let live = true;
    if (!jobId) return undefined;

    const poll = async () => {
      try {
        const job = await fetchJob(jobId);
        if (!live) return;
        setState((previous) => ({ ...previous, job, error: null }));
        if (!FINISHED.includes(job.status)) {
          timer.current = setTimeout(poll, intervalMs);
          return;
        }
        try {
          const result = await fetchJobResult(jobId);
          if (live) setState((previous) => ({ ...previous, result }));
        } catch (resultError) {
          // A failed job often has no result: that is not an error worth showing twice
          if (live && !(job.status === 'failed' && resultError.status === 404)) {
            setState((previous) => ({ ...previous, resultError }));
          }
        }
      } catch (error) {
        if (live) setState((previous) => ({ ...previous, error }));
      }
    };
    poll();
    return () => {
      live = false;
      clearTimeout(timer.current);
    };
  }, [jobId, intervalMs]);

  return state;
}

export function isFinished(job) {
  return Boolean(job && FINISHED.includes(job.status));
}
