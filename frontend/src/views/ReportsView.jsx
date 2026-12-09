import React, { useState } from 'react';
import {
  Briefcase, ClipboardList, Download, FilePlus2, FileText, Layers, ListChecks, Plus, Trash2, UploadCloud,
} from 'lucide-react';
import {
  createCase, deleteCase, downloadReport, fetchCase, fetchCases, fetchReports, generateReport,
} from '../api';
import { SeverityBadge, VerdictBadge } from '../components/Badge';
import EvidenceUpload from '../components/EvidenceUpload';
import { StatusBadge, UploadOutcome } from '../components/JobParts';
import { DataTable, EmptyState, ErrorState, LoadingState, Notice, Pager, Panel, ViewHeader } from '../components/ui';
import { buttonPrimary, buttonSecondary, inputClass } from '../components/styles';
import { useApi } from '../hooks/useApi';
import { formatBytes, formatDate, truncateHash } from '../utils';

const MODULE_NAMES = { static: 'Static', network: 'Network', disk: 'Disk', dynamic: 'Sandbox' };

function NewCase({ onCreated }) {
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const created = await createCase(title.trim(), description.trim());
      setTitle('');
      setDescription('');
      onCreated(created.id);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className="space-y-2">
      <label className="block">
        <span className="text-[11px] font-mono uppercase text-slate-500">Title</span>
        <input className={inputClass} value={title} onChange={(e) => setTitle(e.target.value)} maxLength={200} required />
      </label>
      <label className="block">
        <span className="text-[11px] font-mono uppercase text-slate-500">Description (optional)</span>
        <textarea className={`${inputClass} h-16`} value={description} maxLength={5000}
          onChange={(e) => setDescription(e.target.value)} />
      </label>
      <button type="submit" className={buttonPrimary} disabled={busy || !title.trim()}>
        <Plus className="w-4 h-4" /><span>{busy ? 'Creating...' : 'Create case'}</span>
      </button>
      {error && <ErrorState error={error} />}
    </form>
  );
}

function CaseList({ selectedId, onSelect, refreshKey }) {
  const [offset, setOffset] = useState(0);
  const limit = 15;
  const cases = useApi(() => fetchCases({ limit, offset }), [offset, refreshKey]);
  if (cases.loading && !cases.data) return <LoadingState />;
  if (cases.error) return <ErrorState error={cases.error} onRetry={cases.reload} />;
  if (!cases.data.items.length) {
    return <EmptyState title="No cases yet">A case is created for each upload, or create one here and add evidence to it.</EmptyState>;
  }
  return (
    <div className="space-y-2">
      <ul className="space-y-1.5">
        {cases.data.items.map((item) => (
          <li key={item.id}>
            <button type="button" onClick={() => onSelect(item.id)} aria-current={item.id === selectedId ? 'true' : undefined}
              className={`w-full text-left p-2.5 rounded-lg border text-xs transition-colors cursor-pointer ${
                item.id === selectedId ? 'border-cyan-800/60 bg-cyan-950/30' : 'border-slate-800 hover:bg-slate-900/70'
              }`}>
              <div className="font-semibold text-slate-200 truncate">{item.title}</div>
              <div className="text-[10px] font-mono text-slate-500 mt-0.5">
                {item.submission_count} file(s) · {formatDate(item.created_at)}
              </div>
            </button>
          </li>
        ))}
      </ul>
      <Pager total={cases.data.total} limit={limit} offset={offset} onChange={setOffset} />
    </div>
  );
}

function Assessment({ assessment }) {
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <VerdictBadge verdict={assessment.verdict} size="lg" />
        {assessment.highest_severity && (
          <span className="text-xs text-slate-400 flex items-center gap-1.5">
            Highest severity <SeverityBadge severity={assessment.highest_severity} />
          </span>
        )}
      </div>
      <p className="text-xs text-slate-400">
        The case verdict is the highest verdict of its analyses. There is no combined score: each module's
        signals are shown with the analysis that produced them.
      </p>
      {assessment.reasons.length > 0 && (
        <div className="space-y-2">
          <div className="text-[11px] font-mono uppercase text-slate-500">Why</div>
          {assessment.reasons.map((reason) => (
            <div key={reason.job_id} className="p-3 rounded-lg bg-slate-900/70 border border-slate-800 space-y-1.5">
              <div className="text-xs text-slate-200">
                <span className="font-semibold">{reason.file_name}</span>
                <span className="text-slate-500"> · {MODULE_NAMES[reason.module] || reason.module} analysis</span>
              </div>
              {reason.findings.length > 0 && (
                <ul className="space-y-1">
                  {reason.findings.map((f, i) => (
                    <li key={i} className="flex items-start gap-2 text-xs text-slate-300">
                      <SeverityBadge severity={f.severity} /><span>{f.title}</span>
                    </li>
                  ))}
                </ul>
              )}
              {reason.yara_rules.length > 0 && (
                <div className="text-xs text-slate-400">YARA rules: <span className="font-mono">{reason.yara_rules.join(', ')}</span></div>
              )}
            </div>
          ))}
        </div>
      )}
      <div>
        <div className="text-[11px] font-mono uppercase text-slate-500 mb-1.5">What was analysed</div>
        <DataTable
          rows={assessment.coverage}
          rowKey={(row) => `${row.submission_id}-${row.module}`}
          empty="No evidence in this case yet."
          columns={[
            { key: 'file_name', label: 'File', className: 'text-slate-200 min-w-32 [overflow-wrap:anywhere]' },
            { key: 'module', label: 'Module', render: (row) => MODULE_NAMES[row.module] || row.module },
            { key: 'status', label: 'Status', render: (row) => (row.status === 'not_run'
              ? <span className="text-slate-500">not run</span> : <StatusBadge status={row.status} />) },
            { key: 'verdict', label: 'Verdict', render: (row) => (row.verdict ? <VerdictBadge verdict={row.verdict} size="sm" /> : '-') },
            { key: 'note', label: 'Note', className: 'text-slate-400' },
          ]}
        />
      </div>
      <div>
        <div className="text-[11px] font-mono uppercase text-slate-500 mb-1.5">MITRE ATT&CK techniques</div>
        <p className="text-[11px] text-slate-500 mb-1.5">
          "capability": the file contains what the technique needs. "observed": the behaviour was seen in traffic or in the sandbox.
        </p>
        <DataTable
          rows={assessment.techniques}
          rowKey={(t, i) => `${t.job_id}-${t.technique_id}-${t.evidence_key}-${i}`}
          empty="No evidence maps to a technique."
          columns={[
            { key: 'technique_id', label: 'ID', className: 'font-mono text-cyan-300' },
            { key: 'technique_name', label: 'Technique', className: 'text-slate-200' },
            { key: 'tactic', label: 'Tactic' },
            { key: 'basis', label: 'Basis', className: 'font-mono' },
            { key: 'file_name', label: 'File', className: 'break-all' },
            { key: 'evidence_key', label: 'Evidence', className: 'font-mono break-all text-slate-400' },
          ]}
        />
      </div>
    </div>
  );
}

function Reports({ caseId, caseTitle }) {
  const [title, setTitle] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [offset, setOffset] = useState(0);
  const [version, setVersion] = useState(0);
  const limit = 10;
  const reports = useApi(() => fetchReports({ case_id: caseId, limit, offset }), [caseId, offset, version]);

  const make = async () => {
    setBusy(true);
    setError(null);
    try {
      await generateReport(caseId, title.trim());
      setTitle('');
      setOffset(0);
      setVersion((v) => v + 1);
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  const save = async (id, format) => {
    setError(null);
    try {
      await downloadReport(id, format);
    } catch (e) {
      setError(e);
    }
  };

  return (
    <div className="space-y-3">
      <div className="flex flex-col sm:flex-row gap-2">
        <label className="flex-1">
          <span className="sr-only">Report title</span>
          <input className={inputClass} value={title} maxLength={200} onChange={(e) => setTitle(e.target.value)}
            placeholder={`Report title (default: ${caseTitle})`} />
        </label>
        <button type="button" className={buttonPrimary} onClick={make} disabled={busy}>
          <FilePlus2 className="w-4 h-4" /><span>{busy ? 'Generating...' : 'Generate report'}</span>
        </button>
      </div>
      <p className="text-[11px] text-slate-500">
        A report is a snapshot of the case as it is now. JSON keeps exact values; HTML is for reading and printing,
        with addresses shown defanged (hxxp, [.]).
      </p>
      {error && <ErrorState error={error} />}
      {reports.loading && !reports.data ? <LoadingState /> : reports.error ? <ErrorState error={reports.error} onRetry={reports.reload} /> : (
        <>
          <DataTable
            rows={reports.data.items}
            rowKey={(r) => r.id}
            empty="No reports for this case yet."
            columns={[
              { key: 'title', label: 'Title', className: 'text-slate-200 min-w-32 [overflow-wrap:anywhere]' },
              { key: 'verdict', label: 'Verdict', render: (r) => <VerdictBadge verdict={r.verdict} size="sm" /> },
              { key: 'created_at', label: 'Generated', render: (r) => `${formatDate(r.created_at)} by ${r.created_by || 'unknown'}` },
              { key: 'content_sha256', label: 'SHA256 (JSON)', className: 'font-mono', render: (r) => truncateHash(r.content_sha256) },
              { key: 'download', label: 'Download', render: (r) => (
                <div className="flex gap-1.5">
                  <button type="button" className={buttonSecondary} onClick={() => save(r.id, 'json')}>
                    <Download className="w-3.5 h-3.5" /><span>JSON</span>
                  </button>
                  <button type="button" className={buttonSecondary} onClick={() => save(r.id, 'html')}>
                    <Download className="w-3.5 h-3.5" /><span>HTML</span>
                  </button>
                </div>
              ) },
            ]}
          />
          <Pager total={reports.data.total} limit={limit} offset={offset} onChange={setOffset} />
        </>
      )}
    </div>
  );
}

function CaseDetail({ caseId, health, user, onDeleted }) {
  const [version, setVersion] = useState(0);
  const [received, setReceived] = useState(null);
  const [deleteError, setDeleteError] = useState(null);
  const detail = useApi(() => fetchCase(caseId), [caseId, version]);

  if (detail.loading && !detail.data) return <LoadingState label="Loading the case..." />;
  if (detail.error) return <ErrorState error={detail.error} onRetry={detail.reload} />;
  const data = detail.data;
  const active = data.jobs.some((job) => ['queued', 'running'].includes(job.status));

  const remove = async () => {
    if (!window.confirm(`Delete the case "${data.title}" and its reports? Its evidence and analyses are kept.`)) return;
    try {
      await deleteCase(caseId);
      onDeleted();
    } catch (e) {
      setDeleteError(e);
    }
  };

  return (
    <div className="space-y-4">
      <Panel title={data.title} icon={Briefcase} actions={
        <>
          <button type="button" className={buttonSecondary} onClick={() => setVersion((v) => v + 1)}>Refresh</button>
          {user?.role === 'admin' && (
            <button type="button" className={buttonSecondary} onClick={remove}>
              <Trash2 className="w-3.5 h-3.5" /><span>Delete case</span>
            </button>
          )}
        </>
      }>
        <div className="text-[11px] font-mono text-slate-500">
          Created {formatDate(data.created_at)} by {data.created_by || 'unknown'}
        </div>
        {data.description && <p className="text-xs text-slate-300 whitespace-pre-wrap break-words">{data.description}</p>}
        {deleteError && <ErrorState error={deleteError} />}
        {active && <Notice>Some analyses are still running. Refresh to update the assessment.</Notice>}
      </Panel>
      <Panel title="Assessment" icon={ListChecks}><Assessment assessment={data.assessment} /></Panel>
      <Panel title={`Evidence (${data.submissions.length})`} icon={Layers}>
        <DataTable
          rows={data.submissions}
          rowKey={(s) => s.id}
          empty="No evidence yet."
          columns={[
            { key: 'file_name', label: 'File', className: 'text-slate-200 min-w-32 [overflow-wrap:anywhere]' },
            { key: 'kind', label: 'Kind', className: 'font-mono' },
            { key: 'size_bytes', label: 'Size', render: (s) => formatBytes(s.size_bytes) },
            { key: 'sha256', label: 'SHA256', className: 'font-mono', render: (s) => truncateHash(s.sha256) },
            { key: 'submitted_at', label: 'Submitted', render: (s) => `${formatDate(s.submitted_at)} by ${s.submitted_by || 'unknown'}` },
          ]}
        />
        <div className="pt-2">
          <div className="text-[11px] font-mono uppercase text-slate-500 mb-1.5 flex items-center gap-1.5">
            <UploadCloud className="w-3.5 h-3.5" />Add evidence to this case
          </div>
          <EvidenceUpload
            caseId={caseId}
            title="Drop a file, capture or disk image here"
            hint="The server recognises captures by their content and disk images by their .dd, .img or .raw name, and queues the matching analysis."
            maxBytes={health?.upload_limits_bytes ? Math.max(...Object.values(health.upload_limits_bytes)) : undefined}
            onUploaded={(r) => { setReceived(r); setVersion((v) => v + 1); }}
          />
          {received && <div className="mt-2 space-y-2"><UploadOutcome received={received} expectedModule={received.jobs?.[0]?.module} /></div>}
        </div>
      </Panel>
      <Panel title="Reports" icon={FileText}><Reports caseId={caseId} caseTitle={data.title} /></Panel>
    </div>
  );
}

export default function ReportsView({ health, user }) {
  const [selected, setSelected] = useState(null);
  const [refreshKey, setRefreshKey] = useState(0);

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      <ViewHeader
        title="Cases & Reports"
        description="A case groups the evidence of one investigation. Its assessment and reports are built only from analyses that have finished."
      />
      <div className="grid grid-cols-1 lg:grid-cols-[18rem_1fr] gap-6 items-start">
        <div className="space-y-6">
          <Panel title="Cases" icon={ClipboardList}>
            <CaseList selectedId={selected} onSelect={setSelected} refreshKey={refreshKey} />
          </Panel>
          <Panel title="New case" icon={Plus}>
            <NewCase onCreated={(id) => { setSelected(id); setRefreshKey((k) => k + 1); }} />
          </Panel>
        </div>
        {selected ? (
          <CaseDetail key={selected} caseId={selected} health={health} user={user}
            onDeleted={() => { setSelected(null); setRefreshKey((k) => k + 1); }} />
        ) : (
          <Panel><EmptyState title="Choose a case">Pick a case on the left to see its assessment, evidence and reports.</EmptyState></Panel>
        )}
      </div>
    </div>
  );
}
