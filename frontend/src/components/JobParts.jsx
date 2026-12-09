import React, { useEffect, useState } from 'react';
import { AlertTriangle, CheckCircle2, Clock, Loader2, ShieldAlert, XCircle } from 'lucide-react';
import { fetchJobs } from '../api';
import { isFinished, useApi, useJob } from '../hooks/useApi';
import { formatDate, truncateHash } from '../utils';
import { SeverityBadge, VerdictBadge } from './Badge';
import { DataTable, EmptyState, ErrorState, LoadingState, Notice, Pager, Panel } from './ui';

const STATUS = {
  queued: { label: 'Queued', icon: Clock, tone: 'text-slate-300 border-slate-700 bg-slate-800/60' },
  running: { label: 'Running', icon: Loader2, tone: 'text-cyan-300 border-cyan-800/60 bg-cyan-950/40', spin: true },
  success: { label: 'Finished', icon: CheckCircle2, tone: 'text-emerald-300 border-emerald-800/60 bg-emerald-950/30' },
  partial: { label: 'Partly finished', icon: AlertTriangle, tone: 'text-amber-300 border-amber-800/60 bg-amber-950/30' },
  failed: { label: 'Failed', icon: XCircle, tone: 'text-rose-300 border-rose-800/60 bg-rose-950/30' },
};

const STAGES = {
  starting: 'Starting', analyzing: 'Analysing', submitting: 'Sending to the sandbox',
  sandbox_running: 'Running in the sandbox', parsing: 'Reading the sandbox report',
};

export function StatusBadge({ status, stage }) {
  const config = STATUS[status] || STATUS.queued;
  const Icon = config.icon;
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded border text-[11px] font-medium ${config.tone}`}>
      <Icon className={`w-3 h-3 mr-1 ${config.spin ? 'animate-spin' : ''}`} />
      {config.label}
      {status === 'running' && stage && STAGES[stage] ? ` - ${STAGES[stage]}` : ''}
    </span>
  );
}

export function ModuleStatus({ module: state, unavailableTitle }) {
  if (state.loading) return <LoadingState label="Checking what this server can run..." />;
  if (state.error) return <ErrorState error={state.error} />;
  if (state.available) return null;
  return (
    <Notice tone="warn">
      <div className="font-semibold">{unavailableTitle}</div>
      <div>{state.reason}</div>
    </Notice>
  );
}

/** Recent jobs of one module; selecting one opens it. */
export function RecentJobs({ module, selectedId, onOpen, refreshKey, title = 'Recent analyses' }) {
  const [offset, setOffset] = useState(0);
  const limit = 10;
  const jobs = useApi(() => fetchJobs({ module, limit, offset }), [module, offset, refreshKey]);
  return (
    <Panel title={title} icon={Clock} actions={<button type="button" onClick={jobs.reload}
      className="text-[11px] text-slate-400 hover:text-white cursor-pointer">Refresh</button>}>
      {jobs.loading && !jobs.data ? <LoadingState /> : jobs.error ? <ErrorState error={jobs.error} onRetry={jobs.reload} /> : (
        <>
          <DataTable
            rows={jobs.data.items}
            rowKey={(job) => job.id}
            selectedKey={selectedId}
            onRowClick={(job) => onOpen(job.id)}
            empty="No analyses yet."
            columns={[
              { key: 'file_name', label: 'File', className: 'max-w-[16rem] truncate font-medium text-slate-200' },
              { key: 'status', label: 'Status', render: (job) => <StatusBadge status={job.status} stage={job.stage} /> },
              { key: 'verdict', label: 'Verdict', render: (job) => job.verdict ? <VerdictBadge verdict={job.verdict} size="sm" /> : '-' },
              { key: 'created_at', label: 'Requested', render: (job) => formatDate(job.created_at) },
              { key: 'requested_by', label: 'By' },
            ]}
          />
          <Pager total={jobs.data.total} limit={limit} offset={offset} onChange={setOffset} />
        </>
      )}
    </Panel>
  );
}

/**
 * Follows a job and hands its result to `children(result, job)` once there is one.
 * `onFinished` is called once the job has finished, for lists that show its status.
 */
export function JobResult({ jobId, children, onFinished }) {
  const { job, result, error, resultError } = useJob(jobId);
  const finished = isFinished(job);
  useEffect(() => {
    if (finished) onFinished?.();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [finished]);
  if (error) return <ErrorState error={error} />;
  if (!job) return <LoadingState label="Loading the analysis..." />;
  return (
    <div className="space-y-4">
      <Panel>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0">
            <div className="text-sm font-semibold text-white truncate">{job.file_name}</div>
            <div className="text-[11px] font-mono text-slate-500 mt-0.5">
              SHA256 {truncateHash(job.sha256, 12)} · requested {formatDate(job.created_at)} by {job.requested_by || 'unknown'}
            </div>
          </div>
          <div className="flex items-center gap-2">
            <StatusBadge status={job.status} stage={job.stage} />
            {job.verdict && <VerdictBadge verdict={job.verdict} />}
          </div>
        </div>
        {job.error && <ErrorState error={job.error} />}
        {['queued', 'running'].includes(job.status) && (
          <p className="text-xs text-slate-400">This page updates by itself while the analysis runs.</p>
        )}
      </Panel>
      {resultError && <ErrorState error={resultError} />}
      {result && children(result, job)}
    </div>
  );
}

export function Findings({ findings }) {
  if (!findings?.length) return <EmptyState title="No findings">Nothing in this result was flagged.</EmptyState>;
  return (
    <ul className="space-y-2">
      {findings.map((finding, index) => (
        <li key={`${finding.key}-${index}`} className="p-3 rounded-lg bg-slate-900/70 border border-slate-800">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={finding.severity} />
            <span className="text-xs font-semibold text-slate-100">{finding.title}</span>
          </div>
          {finding.detail && finding.detail !== finding.title && (
            <p className="text-xs text-slate-400 mt-1.5 break-words">{finding.detail}</p>
          )}
        </li>
      ))}
    </ul>
  );
}

export function IndicatorTable({ indicators }) {
  const [offset, setOffset] = useState(0);
  const limit = 25;
  const rows = indicators || [];
  return (
    <div className="space-y-2">
      <DataTable
        rows={rows.slice(offset, offset + limit)}
        rowKey={(row) => `${row.type}:${row.value}`}
        empty="No indicators."
        columns={[
          { key: 'type', label: 'Type', className: 'font-mono text-slate-400 whitespace-nowrap' },
          { key: 'value', label: 'Value', className: 'font-mono break-all text-slate-200' },
          { key: 'severity', label: 'Severity', render: (row) => <SeverityBadge severity={row.severity} /> },
          { key: 'context', label: 'Where' },
        ]}
      />
      <Pager total={rows.length} limit={limit} offset={offset} onChange={setOffset} />
    </div>
  );
}

/** Warnings, errors and the module's stated limitations. */
export function ResultNotes({ result }) {
  const limitations = result.details?.limitations || [];
  const errors = result.errors || [];
  const warnings = result.warnings || [];
  if (!limitations.length && !errors.length && !warnings.length) return null;
  const text = (item) => (typeof item === 'string' ? item : `${item.stage || 'error'}: ${item.error_type || 'error'}`);
  return (
    <Panel title="Warnings and limitations" icon={ShieldAlert}>
      {errors.length > 0 && (
        <ul className="list-disc pl-5 text-xs text-rose-300 space-y-1">{errors.map((e, i) => <li key={i}>{text(e)}</li>)}</ul>
      )}
      {warnings.length > 0 && (
        <ul className="list-disc pl-5 text-xs text-amber-200 space-y-1">{warnings.map((w, i) => <li key={i}>{text(w)}</li>)}</ul>
      )}
      {limitations.length > 0 && (
        <div>
          <div className="text-[11px] font-mono uppercase text-slate-500 mb-1">What this analysis cannot see</div>
          <ul className="list-disc pl-5 text-xs text-slate-400 space-y-1">{limitations.map((l, i) => <li key={i}>{l}</li>)}</ul>
        </div>
      )}
    </Panel>
  );
}

/** What the upload response says happened, when it is not simply "queued for the module of this view". */
export function UploadOutcome({ received, expectedModule }) {
  if (!received) return null;
  const job = received.jobs?.[0];
  return (
    <>
      {received.unavailable?.map((item) => (
        <Notice key={item.module} tone="warn">
          The file was stored, but the {item.module} module cannot run here: {item.reason}
        </Notice>
      ))}
      {job && job.module !== expectedModule && (
        <Notice>
          The server recognised this file as "{received.kind}" and queued {job.module} analysis instead.
        </Notice>
      )}
      {received.already_known && (
        <Notice>This exact file was uploaded before; it is stored once and analysed again.</Notice>
      )}
    </>
  );
}
