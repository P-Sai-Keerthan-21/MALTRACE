import React, { useState } from 'react';
import { Activity, Globe, Network, Radar, UploadCloud } from 'lucide-react';
import { useModule } from '../hooks/useApi';
import EvidenceUpload from '../components/EvidenceUpload';
import {
  Findings, IndicatorTable, JobResult, ModuleStatus, RecentJobs, ResultNotes, UploadOutcome,
} from '../components/JobParts';
import { DataTable, Panel, Stat, ViewHeader } from '../components/ui';
import { cellText } from '../components/styles';
import { formatBytes } from '../utils';

function NetworkResult({ result }) {
  const details = result.details || {};
  const capture = details.capture || {};
  const protocols = Object.entries(details.protocols || {}).sort((a, b) => b[1] - a[1]);
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <Stat label="Packets" value={capture.packets} />
        <Stat label="Data" value={capture.bytes !== undefined ? formatBytes(capture.bytes) : null} />
        <Stat label="Connections" value={details.connection_count} />
        <Stat label="DNS names / HTTP requests" value={`${details.dns_count ?? 0} / ${details.http_request_count ?? 0}`} />
      </div>
      <Panel title="Capture" icon={Activity}>
        <div className="text-xs text-slate-400 font-mono space-y-1">
          <div>Format: {cellText(capture.format)} · link type {cellText(capture.link_type)}</div>
          <div>From {cellText(capture.first_seen)} to {cellText(capture.last_seen)}</div>
          {protocols.length > 0 && <div>Protocols: {protocols.map(([name, count]) => `${name} ${count}`).join(', ')}</div>}
        </div>
      </Panel>
      <Panel title="Findings" icon={Radar}><Findings findings={result.findings} /></Panel>
      <Panel title={`Connections (largest first${details.connections?.length < details.connection_count ? `, ${details.connections.length} shown` : ''})`} icon={Network}>
        <DataTable
          rows={details.connections}
          rowKey={(c, i) => `${c.protocol}-${c.src}-${c.sport}-${c.dst}-${c.dport}-${i}`}
          empty="No connections."
          columns={[
            { key: 'protocol', label: 'Proto', className: 'font-mono' },
            { key: 'src', label: 'From', className: 'font-mono', render: (c) => `${c.src}${c.sport != null ? `:${c.sport}` : ''}` },
            { key: 'dst', label: 'To', className: 'font-mono', render: (c) => `${c.dst}${c.dport != null ? `:${c.dport}` : ''}` },
            { key: 'packets', label: 'Packets' },
            { key: 'bytes', label: 'Bytes', render: (c) => formatBytes(c.bytes) },
            { key: 'first_seen', label: 'First seen', className: 'font-mono whitespace-nowrap' },
          ]}
        />
      </Panel>
      <Panel title="DNS" icon={Globe}>
        <DataTable
          rows={details.dns}
          rowKey={(d, i) => `${d.name}-${d.type}-${i}`}
          empty="No DNS traffic."
          columns={[
            { key: 'name', label: 'Name', className: 'font-mono break-all text-slate-200' },
            { key: 'type', label: 'Type', className: 'font-mono' },
            { key: 'queries', label: 'Queries' },
            { key: 'rcodes', label: 'Answer codes', className: 'font-mono' },
            { key: 'answers', label: 'Answers', className: 'font-mono break-all' },
          ]}
        />
      </Panel>
      <Panel title="HTTP requests" icon={Globe}>
        <DataTable
          rows={details.http}
          rowKey={(h, i) => `${h.time}-${i}`}
          empty="No unencrypted HTTP requests."
          columns={[
            { key: 'method', label: 'Method', className: 'font-mono' },
            { key: 'url', label: 'URL', className: 'font-mono break-all text-slate-200' },
            { key: 'user_agent', label: 'User agent', className: 'break-all' },
            { key: 'src', label: 'From', className: 'font-mono' },
            { key: 'time', label: 'Time', className: 'font-mono whitespace-nowrap' },
          ]}
        />
      </Panel>
      <Panel title="Indicators" icon={Globe}><IndicatorTable indicators={result.indicators} /></Panel>
      <ResultNotes result={result} />
    </div>
  );
}

export default function NetworkAnalysisView({ health }) {
  const module = useModule('network');
  const [jobId, setJobId] = useState(null);
  const [received, setReceived] = useState(null);
  const [refreshKey, setRefreshKey] = useState(0);

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      <ViewHeader
        title="Network Capture Analysis"
        description="Upload a PCAP or PCAPNG capture. Connections, DNS lookups and unencrypted HTTP requests are read from packet headers; nothing is replayed or contacted. Traffic to external addresses is normal and is not flagged by itself."
      />
      <ModuleStatus module={module} unavailableTitle="Network analysis is not available on this server." />
      {module.available !== false && (
      <Panel title="Upload a capture" icon={UploadCloud}>
        <EvidenceUpload
          kind="pcap"
          maxBytes={health?.upload_limits_bytes?.pcap}
          title="Drop a capture here or click to choose one"
          hint="The capture is stored read-only and parsed in a separate, limited process."
          formats="PCAP / PCAPNG"
          onUploaded={(r) => {
            setReceived(r);
            setJobId(r.jobs?.[0]?.id || null);
            setRefreshKey((k) => k + 1);
          }}
        />
        <UploadOutcome received={received} expectedModule="network" />
      </Panel>
      )}
      {jobId && <JobResult key={jobId} jobId={jobId} onFinished={() => setRefreshKey((k) => k + 1)}>{(result) => <NetworkResult result={result} />}</JobResult>}
      <RecentJobs module="network" selectedId={jobId} refreshKey={refreshKey}
        onOpen={(id) => { setReceived(null); setJobId(id); }} title="Recent capture analyses" />
    </div>
  );
}
