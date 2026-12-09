import React, { useState } from 'react';
import { Cpu, FileWarning, Globe, Play, Radar, ShieldAlert, TerminalSquare } from 'lucide-react';
import { fetchJobs, requestJob } from '../api';
import {
  Findings, IndicatorTable, JobResult, ModuleStatus, RecentJobs, ResultNotes,
} from '../components/JobParts';
import { VerdictBadge } from '../components/Badge';
import { DataTable, ErrorState, LoadingState, Notice, Pager, Panel, Stat, ViewHeader } from '../components/ui';
import { buttonPrimary, cellText } from '../components/styles';
import { useApi, useModule } from '../hooks/useApi';
import { formatDate, truncateHash } from '../utils';

function List({ title, items }) {
  if (!items?.length) return null;
  return (
    <div>
      <div className="text-[11px] font-mono uppercase text-slate-500 mb-1">{title} ({items.length})</div>
      <ul className="text-xs font-mono text-slate-300 space-y-0.5 max-h-48 overflow-y-auto break-all">
        {items.map((item, i) => <li key={i}>{item}</li>)}
      </ul>
    </div>
  );
}

function Task({ task, index }) {
  return (
    <Panel title={`Sandbox task ${index + 1}`} icon={Cpu}>
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <Stat label="Sandbox score" value={task.sandbox_score} />
        <Stat label="Processes" value={task.process_count} />
        <Stat label="Run time" value={task.duration_seconds != null ? `${task.duration_seconds} s` : null} />
        <Stat label="Guest" value={[task.platform, task.package].filter(Boolean).join(' / ') || null} />
      </div>
      {task.families?.length > 0 && (
        <Notice tone="warn">Families detected: {task.families.join(', ')}</Notice>
      )}
      <DataTable
        rows={task.processes}
        rowKey={(p, i) => `${p.pid}-${i}`}
        empty="No process activity was recorded."
        columns={[
          { key: 'pid', label: 'PID', className: 'font-mono' },
          { key: 'parent_pid', label: 'Parent', className: 'font-mono' },
          { key: 'name', label: 'Process', className: 'font-mono text-slate-200' },
          { key: 'command_line', label: 'Command line', className: 'font-mono break-all' },
          { key: 'api_calls', label: 'API calls' },
        ]}
      />
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <List title="Commands run" items={task.commands} />
        <List title="Files written" items={task.files_written} />
        <List title="Files deleted" items={task.files_deleted} />
        <List title="Registry keys written" items={task.registry_written} />
        <List title="Registry keys deleted" items={task.registry_deleted} />
        <List title="Mutexes" items={task.mutexes} />
        <List title="Services created" items={task.services_created} />
        <List title="Services started" items={task.services_started} />
        <List title="Domains" items={task.domains} />
        <List title="HTTP requests" items={task.http?.map((h) => `${h.method || ''} ${h.url}`)} />
        <List title="Connections" items={task.connections?.map((c) => `${c.protocol} ${c.address}:${c.port ?? ''}`)} />
        <List title="Dropped files" items={task.dropped_files?.map((f) => `${f.name || '(no name)'} ${f.sha256 ? truncateHash(f.sha256) : ''}`)} />
        <List title="Extracted payloads" items={task.payloads?.map((p) => `${p.type || 'payload'} ${p.sha256 ? truncateHash(p.sha256) : ''}${p.yara?.length ? ` [${p.yara.join(', ')}]` : ''}`)} />
        <List title="Malware configurations found" items={task.config_families} />
      </div>
    </Panel>
  );
}

function DynamicResult({ result }) {
  const details = result.details || {};
  return (
    <div className="space-y-4">
      <Notice>
        Sample network route in the sandbox: <span className="font-mono">{cellText(details.network_route)}</span>.
        {' '}{details.task_count > (details.tasks?.length || 0) && `${details.task_count - details.tasks.length} task(s) produced no usable report.`}
      </Notice>
      <Panel title="Findings" icon={Radar}><Findings findings={result.findings} /></Panel>
      {(details.tasks || []).map((task, index) => <Task key={index} task={task} index={index} />)}
      <Panel title="Indicators" icon={Globe}><IndicatorTable indicators={result.indicators} /></Panel>
      <ResultNotes result={result} />
    </div>
  );
}

/** Files already analysed statically; dynamic analysis runs on one of their submissions. */
function SubmissionPicker({ onRequested }) {
  const [offset, setOffset] = useState(0);
  const [chosen, setChosen] = useState(null);
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const limit = 10;
  const files = useApi(() => fetchJobs({ module: 'static', limit, offset }), [offset]);

  const start = async () => {
    setBusy(true);
    setError(null);
    try {
      const job = await requestJob(chosen.submission_id, 'dynamic', true);
      setChosen(null);
      setConfirmed(false);
      onRequested(job.id);
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  if (files.loading && !files.data) return <LoadingState />;
  if (files.error) return <ErrorState error={files.error} onRetry={files.reload} />;
  return (
    <div className="space-y-3">
      <p className="text-xs text-slate-400">
        Choose a file that was uploaded for static analysis. Files must be uploaded first, so they are hashed and
        stored before anything is sent to the sandbox.
      </p>
      <DataTable
        rows={files.data.items}
        rowKey={(job) => job.id}
        selectedKey={chosen?.id}
        onRowClick={(job) => { setChosen(job); setConfirmed(false); setError(null); }}
        empty="No files have been uploaded yet. Upload one in Static Analysis first."
        columns={[
          { key: 'file_name', label: 'File', className: 'font-medium text-slate-200 max-w-[16rem] truncate' },
          { key: 'sha256', label: 'SHA256', className: 'font-mono', render: (job) => truncateHash(job.sha256) },
          { key: 'verdict', label: 'Static verdict', render: (job) => (job.verdict ? <VerdictBadge verdict={job.verdict} size="sm" /> : '-') },
          { key: 'created_at', label: 'Uploaded', render: (job) => formatDate(job.created_at) },
        ]}
      />
      <Pager total={files.data.total} limit={limit} offset={offset} onChange={setOffset} />
      {chosen && (
        <div className="p-4 rounded-xl border border-amber-800/60 bg-amber-950/20 space-y-3">
          <div className="flex items-start space-x-2 text-xs text-amber-100">
            <ShieldAlert className="w-4 h-4 shrink-0 text-amber-400 mt-px" />
            <div className="space-y-1">
              <div className="font-semibold">"{chosen.file_name}" will be executed in the sandbox.</div>
              <div>
                The file is sent to the CAPE sandbox configured on this server and run in its virtual machine. It is
                never run on this machine. Whether the virtual machine can reach the internet depends on the sandbox
                host's setup, which this platform cannot check.
              </div>
            </div>
          </div>
          <label className="flex items-center space-x-2 text-xs text-slate-200 cursor-pointer">
            <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)}
              className="accent-cyan-500" />
            <span>I understand that this file will be executed in the sandbox.</span>
          </label>
          <button type="button" className={buttonPrimary} disabled={!confirmed || busy} onClick={start}>
            <Play className="w-4 h-4" /><span>{busy ? 'Sending...' : 'Run in the sandbox'}</span>
          </button>
        </div>
      )}
      {error && <ErrorState error={error} />}
    </div>
  );
}

export default function DynamicAnalysisView() {
  const module = useModule('dynamic');
  const [jobId, setJobId] = useState(null);
  const [refreshKey, setRefreshKey] = useState(0);

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      <ViewHeader
        title="Dynamic Sandbox Analysis"
        description="Run a file in your own CAPEv2 sandbox and import what it did: processes, file and registry changes, network activity, signatures and family detections. Nothing is executed on the MALTRACE host."
      />
      <ModuleStatus module={module}
        unavailableTitle="Dynamic analysis is not available: no sandbox is set up for this server." />
      {module.available === false && (
        <p className="text-xs text-slate-400">
          An administrator can connect a CAPEv2 sandbox with the <span className="font-mono">SANDBOX_*</span> settings
          in the server's <span className="font-mono">.env</span> file. Earlier sandbox results, if any, are listed below.
        </p>
      )}
      {module.available && (
        <Panel title="Choose a file to run" icon={FileWarning}>
          <SubmissionPicker onRequested={(id) => { setJobId(id); setRefreshKey((k) => k + 1); }} />
        </Panel>
      )}
      {jobId && <JobResult key={jobId} jobId={jobId} onFinished={() => setRefreshKey((k) => k + 1)}>{(result) => <DynamicResult result={result} />}</JobResult>}
      <RecentJobs module="dynamic" selectedId={jobId} refreshKey={refreshKey} onOpen={setJobId}
        title="Sandbox analyses" />
      {!jobId && module.available && (
        <p className="text-[11px] text-slate-500 flex items-center space-x-1.5">
          <TerminalSquare className="w-3.5 h-3.5" />
          <span>A sandbox run usually takes several minutes; this page follows it once started.</span>
        </p>
      )}
    </div>
  );
}
