import React, { useState } from 'react';
import { FileSearch, FolderTree, Globe, HardDrive, Radar, UploadCloud } from 'lucide-react';
import { fetchDiskEntries } from '../api';
import { SeverityBadge } from '../components/Badge';
import EvidenceUpload from '../components/EvidenceUpload';
import {
  Findings, IndicatorTable, JobResult, ModuleStatus, RecentJobs, ResultNotes, UploadOutcome,
} from '../components/JobParts';
import { DataTable, ErrorState, LoadingState, Pager, Panel, Stat, ViewHeader } from '../components/ui';
import { cellText } from '../components/styles';
import { useApi, useModule } from '../hooks/useApi';
import { formatBytes, truncateHash } from '../utils';

function FileListing({ jobId }) {
  const [offset, setOffset] = useState(0);
  const limit = 50;
  const entries = useApi(() => fetchDiskEntries(jobId, { limit, offset }), [jobId, offset]);
  if (entries.loading && !entries.data) return <LoadingState label="Loading the file listing..." />;
  if (entries.error) return <ErrorState error={entries.error} onRetry={entries.reload} />;
  return (
    <div className="space-y-2">
      <DataTable
        rows={entries.data.items}
        rowKey={(e, i) => `${offset + i}`}
        empty="No files were listed."
        columns={[
          { key: 'partition_index', label: 'Part.', className: 'font-mono' },
          { key: 'path', label: 'Path', className: 'font-mono break-all text-slate-200' },
          { key: 'type', label: 'Type', className: 'font-mono' },
          { key: 'size', label: 'Size', render: (e) => (e.size != null ? formatBytes(e.size) : '-') },
          { key: 'deleted', label: 'Deleted', render: (e) => (e.deleted ? <span className="text-amber-300">yes</span> : 'no') },
          { key: 'severity', label: 'Flag', render: (e) => (e.severity ? <SeverityBadge severity={e.severity} /> : '-') },
          { key: 'sha256', label: 'SHA256', className: 'font-mono', render: (e) => (e.sha256 ? truncateHash(e.sha256) : '-') },
        ]}
      />
      <Pager total={entries.data.total} limit={limit} offset={offset} onChange={setOffset} />
    </div>
  );
}

function DiskResult({ result, jobId }) {
  const details = result.details || {};
  const statistics = details.statistics || {};
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <Stat label="Image size" value={details.image?.size_bytes != null ? formatBytes(details.image.size_bytes) : null} />
        <Stat label="Partitions" value={details.partitions?.length} />
        <Stat label="Files listed" value={details.entry_count} />
        <Stat label="Suspicious files" value={details.suspicious_file_count}
          tone={details.suspicious_file_count ? 'text-amber-300' : 'text-white'} />
      </div>
      <Panel title="Image" icon={HardDrive}>
        <div className="text-xs font-mono text-slate-400 space-y-1 break-all">
          <div>Partition table: {cellText(details.partition_table?.type || details.partition_table)}</div>
          {details.hashes && ['sha256', 'sha1', 'md5'].filter((name) => details.hashes[name]).map((name) => (
            <div key={name}>{name.toUpperCase()}: {details.hashes[name]}</div>
          ))}
          {statistics.files_analyzed !== undefined && <div>Files analysed: {statistics.files_analyzed}</div>}
        </div>
        <DataTable
          rows={details.partitions}
          rowKey={(p) => p.index}
          empty="No partitions."
          columns={[
            { key: 'index', label: '#', className: 'font-mono' },
            { key: 'description', label: 'Description' },
            { key: 'start_sector', label: 'Start sector', className: 'font-mono' },
            { key: 'length_bytes', label: 'Size', render: (p) => (p.length_bytes != null ? formatBytes(p.length_bytes) : '-') },
            { key: 'filesystem', label: 'Filesystem', className: 'font-mono', render: (p) => cellText(p.filesystem?.type) },
          ]}
        />
      </Panel>
      <Panel title="Findings" icon={Radar}><Findings findings={result.findings} /></Panel>
      <Panel title="Suspicious files" icon={FileSearch}>
        <DataTable
          rows={details.suspicious_files}
          rowKey={(f, i) => `${f.partition}-${f.inode}-${i}`}
          empty="No suspicious files."
          columns={[
            { key: 'severity', label: 'Severity', render: (f) => <SeverityBadge severity={f.severity} /> },
            { key: 'path', label: 'Path', className: 'font-mono break-all text-slate-200' },
            { key: 'file_type', label: 'Type', className: 'font-mono' },
            { key: 'reasons', label: 'Why', render: (f) => (f.reasons || []).map((r) => r.detail).join('; ') || '-' },
            { key: 'deleted', label: 'Deleted', render: (f) => (f.deleted ? 'yes' : 'no') },
          ]}
        />
      </Panel>
      <Panel title="Indicators" icon={Globe}><IndicatorTable indicators={result.indicators} /></Panel>
      <Panel title="File listing" icon={FolderTree}><FileListing jobId={jobId} /></Panel>
      <ResultNotes result={result} />
    </div>
  );
}

export default function DiskForensicsView({ health }) {
  const module = useModule('disk');
  const [jobId, setJobId] = useState(null);
  const [received, setReceived] = useState(null);
  const [refreshKey, setRefreshKey] = useState(0);

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      <ViewHeader
        title="Disk Image Forensics"
        description="Upload a RAW disk image (.dd, .img, .raw). Partitions and files are read without mounting the image; files are copied out for static analysis and deleted afterwards. Nothing from the image is executed."
      />
      <ModuleStatus module={module} unavailableTitle="Disk analysis is not available on this server." />
      {module.available !== false && (
      <Panel title="Upload a disk image" icon={UploadCloud}>
        <EvidenceUpload
          kind="disk_image"
          maxBytes={health?.upload_limits_bytes?.disk_image}
          title="Drop a RAW image here or click to choose one"
          hint="E01, VMDK and VHD containers must be converted to RAW first."
          formats="RAW (.dd, .img, .raw)"
          onUploaded={(r) => {
            setReceived(r);
            setJobId(r.jobs?.[0]?.id || null);
            setRefreshKey((k) => k + 1);
          }}
        />
        <UploadOutcome received={received} expectedModule="disk" />
      </Panel>
      )}
      {jobId && <JobResult key={jobId} jobId={jobId} onFinished={() => setRefreshKey((k) => k + 1)}>{(result) => <DiskResult result={result} jobId={jobId} />}</JobResult>}
      <RecentJobs module="disk" selectedId={jobId} refreshKey={refreshKey}
        onOpen={(id) => { setReceived(null); setJobId(id); }} title="Recent disk analyses" />
    </div>
  );
}
