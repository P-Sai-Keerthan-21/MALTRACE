import React, { useEffect, useState } from 'react';
import { Crosshair, Search, X } from 'lucide-react';
import { fetchIoc, fetchIocs } from '../api';
import { SeverityBadge } from '../components/Badge';
import { DataTable, ErrorState, LoadingState, Notice, Pager, Panel, ViewHeader } from '../components/ui';
import { inputClass } from '../components/styles';
import { useApi } from '../hooks/useApi';
import { formatDate, truncateHash } from '../utils';

const TYPES = [
  ['', 'All types'], ['domain', 'Domain'], ['url', 'URL'], ['ipv4', 'IPv4'], ['ipv6', 'IPv6'], ['email', 'Email'],
  ['sha256', 'SHA256'], ['registry_key', 'Registry key'], ['windows_path', 'Windows path'], ['unix_path', 'Unix path'],
];
const MODULE_NAMES = { static: 'Static', network: 'Network', disk: 'Disk', dynamic: 'Sandbox' };

function Sightings({ iocId, onClose }) {
  const [offset, setOffset] = useState(0);
  const limit = 25;
  const ioc = useApi(() => fetchIoc(iocId, { limit, offset }), [iocId, offset]);
  return (
    <Panel title="Where this indicator was seen" icon={Crosshair}
      actions={<button type="button" onClick={onClose} aria-label="Close" className="p-1 text-slate-400 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button>}>
      {ioc.loading && !ioc.data ? <LoadingState /> : ioc.error ? <ErrorState error={ioc.error} onRetry={ioc.reload} /> : (
        <>
          <div className="text-xs space-y-1">
            <div className="font-mono text-slate-200 break-all">{ioc.data.value}</div>
            <div className="text-slate-500 font-mono">{ioc.data.type} · first seen {formatDate(ioc.data.first_seen_at)}</div>
          </div>
          {ioc.data.stored_evidence?.length > 0 && (
            <Notice tone="warn">
              This hash is also a file stored as evidence:{' '}
              {ioc.data.stored_evidence.map((e) => e.file_names.join(', ')).join('; ')}
              {ioc.data.stored_evidence.some((e) => e.purged_at) && ' (stored copy since removed)'}.
            </Notice>
          )}
          <DataTable
            rows={ioc.data.sightings.items}
            rowKey={(s) => s.job_id}
            empty="No sightings."
            columns={[
              { key: 'file_name', label: 'Evidence', className: 'font-medium text-slate-200 break-all' },
              { key: 'module', label: 'Module', render: (s) => MODULE_NAMES[s.module] || s.module },
              { key: 'severity', label: 'Severity', render: (s) => <SeverityBadge severity={s.severity} /> },
              { key: 'context', label: 'Context' },
              { key: 'sha256', label: 'File SHA256', className: 'font-mono', render: (s) => truncateHash(s.sha256) },
              { key: 'seen_at', label: 'Analysed', render: (s) => formatDate(s.seen_at) },
            ]}
          />
          <Pager total={ioc.data.sightings.total} limit={limit} offset={offset} onChange={setOffset} />
        </>
      )}
    </Panel>
  );
}

export default function ThreatIntelView() {
  const [typed, setTyped] = useState('');
  const [q, setQ] = useState('');
  const [type, setType] = useState('');
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState(null);
  const limit = 50;

  // Search as the analyst types, without a request for every key
  useEffect(() => {
    const timer = setTimeout(() => { setQ(typed.trim()); setOffset(0); }, 300);
    return () => clearTimeout(timer);
  }, [typed]);

  const iocs = useApi(() => fetchIocs({ q, type, limit, offset }), [q, type, offset]);

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      <ViewHeader
        title="Indicator Intelligence"
        description="Every indicator found by any module, once each, with the evidence it was seen in. Indicators are listed as found: being listed does not make an address or name malicious."
      />
      <Panel>
        <div className="flex flex-col sm:flex-row gap-2">
          <label className="relative flex-1">
            <span className="sr-only">Search indicators</span>
            <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input className={`${inputClass} pl-9`} value={typed} maxLength={2048}
              onChange={(e) => setTyped(e.target.value)} placeholder="Search by value, e.g. example.com" />
          </label>
          <label className="sm:w-48">
            <span className="sr-only">Indicator type</span>
            <select className={inputClass} value={type} onChange={(e) => { setType(e.target.value); setOffset(0); }}>
              {TYPES.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </select>
          </label>
        </div>
        {iocs.loading && !iocs.data ? <LoadingState /> : iocs.error ? <ErrorState error={iocs.error} onRetry={iocs.reload} /> : (
          <>
            <DataTable
              rows={iocs.data.items}
              rowKey={(row) => row.id}
              selectedKey={selected}
              onRowClick={(row) => setSelected(row.id)}
              empty={q || type ? 'No indicator matches this search.' : 'No indicators yet. They appear here once evidence has been analysed.'}
              columns={[
                { key: 'type', label: 'Type', className: 'font-mono text-slate-400 whitespace-nowrap' },
                { key: 'value', label: 'Value', className: 'font-mono break-all text-slate-200' },
                { key: 'highest_severity', label: 'Highest severity', render: (row) => <SeverityBadge severity={row.highest_severity} /> },
                { key: 'sighting_count', label: 'Sightings' },
                { key: 'evidence_count', label: 'Files' },
                { key: 'first_seen_at', label: 'First seen', render: (row) => formatDate(row.first_seen_at) },
              ]}
            />
            <Pager total={iocs.data.total} limit={limit} offset={offset} onChange={setOffset} />
          </>
        )}
      </Panel>
      {selected && <Sightings key={selected} iocId={selected} onClose={() => setSelected(null)} />}
    </div>
  );
}
