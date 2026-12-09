import React, { useState, useEffect } from 'react';
import { 
  FileText, 
  Hash, 
  Binary, 
  ShieldAlert, 
  Layers, 
  Code2, 
  Download, 
  Copy, 
  Check, 
  Search, 
  AlertTriangle, 
  Info, 
  ShieldCheck, 
  Clock, 
  ExternalLink,
  ChevronLeft,
  ChevronRight,
  Loader2
} from 'lucide-react';
import { VerdictBadge, SeverityBadge, FileTypeBadge } from './Badge';
import { formatBytes, formatDate, copyToClipboard } from '../utils';
import { downloadExportReport, fetchInvestigationStrings } from '../api';

export default function AnalysisReport({ report, onNewAnalysis }) {
  const [activeTab, setActiveTab] = useState('summary');
  const [copiedKey, setCopiedKey] = useState(null);
  const [stringsSearch, setStringsSearch] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [stringsEncoding, setStringsEncoding] = useState('all');
  const [stringsPage, setStringsPage] = useState(0);
  const STRINGS_PAGE_SIZE = 100;
  // The last answer from the server, and which request (stringsKey) it belongs to
  const [stringsResult, setStringsResult] = useState({ key: null, items: [], total: 0, error: '' });
  const [jsonCopied, setJsonCopied] = useState(false);

  useEffect(() => {
    const timer = setTimeout(() => {
      setDebouncedSearch(stringsSearch);
      setStringsPage(0);
    }, 250);
    return () => clearTimeout(timer);
  }, [stringsSearch]);

  // Each report gets its own component (keyed by analysis_id), so only the encoding resets the page here
  const analysisId = report?.analysis_id;
  const stringsKey = JSON.stringify([analysisId, stringsPage, debouncedSearch, stringsEncoding]);
  const serverStrings = stringsResult.items;
  const serverStringsTotal = stringsResult.total;
  const stringsLoading = activeTab === 'strings' && Boolean(analysisId) && stringsResult.key !== stringsKey;
  const stringsError = stringsResult.key === stringsKey ? stringsResult.error : '';

  useEffect(() => {
    if (activeTab !== 'strings' || !analysisId) return undefined;
    let cancelled = false;
    fetchInvestigationStrings(analysisId, {
      limit: STRINGS_PAGE_SIZE,
      offset: stringsPage * STRINGS_PAGE_SIZE,
      search: debouncedSearch,
      encoding: stringsEncoding,
    })
      .then((res) => {
        if (!cancelled) setStringsResult({ key: stringsKey, items: res.items || [], total: res.total || 0, error: '' });
      })
      .catch((err) => {
        if (!cancelled) {
          setStringsResult((previous) => ({
            ...previous, key: stringsKey, error: err.message || 'Failed to load extracted strings.',
          }));
        }
      });
    return () => {
      cancelled = true;
    };
  }, [activeTab, analysisId, stringsKey, stringsPage, debouncedSearch, stringsEncoding]);

  if (!report) return null;

  const summary = report.summary || {};
  const file = report.file || {};
  const fileType = report.file_type || {};
  const fileInfo = report.file_info || {};
  const hashes = report.hashes || {};
  const strings = report.strings || {};
  const yara = report.yara || {};
  const metadata = report.metadata || {};
  const errors = report.errors || [];
  const warnings = report.warnings || [];

  const handleCopy = async (text, key) => {
    const ok = await copyToClipboard(text);
    if (ok) {
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 2000);
    }
  };

  const handleCopyJson = async () => {
    const ok = await copyToClipboard(JSON.stringify(report, null, 2));
    if (ok) {
      setJsonCopied(true);
      setTimeout(() => setJsonCopied(false), 2000);
    }
  };

  // Fallback local strings when analysis_id is unavailable
  const asciiStrings = strings.ascii || [];
  const utf16Strings = strings.utf16le || [];
  let localCombined = [];
  if (!report.analysis_id) {
    if (stringsEncoding === 'all' || stringsEncoding === 'ascii') {
      localCombined.push(...asciiStrings.map(s => ({ ...s, encoding: 'ASCII' })));
    }
    if (stringsEncoding === 'all' || stringsEncoding === 'utf16') {
      localCombined.push(...utf16Strings.map(s => ({ ...s, encoding: 'UTF-16LE' })));
    }
    if (debouncedSearch) {
      const needle = debouncedSearch.toLowerCase();
      localCombined = localCombined.filter(s => (s.value || '').toLowerCase().includes(needle));
    }
  }
  const displayedStrings = report.analysis_id
    ? serverStrings
    : localCombined.slice(stringsPage * STRINGS_PAGE_SIZE, (stringsPage + 1) * STRINGS_PAGE_SIZE);
  const totalFilteredStrings = report.analysis_id ? serverStringsTotal : localCombined.length;
  const totalPages = Math.max(1, Math.ceil(totalFilteredStrings / STRINGS_PAGE_SIZE));

  const iocs = strings.iocs || {};
  const totalIocs = Object.values(iocs).reduce((acc, arr) => acc + (Array.isArray(arr) ? arr.length : 0), 0);
  const suspiciousApis = (strings.suspicious || {}).apis || {};

  const tabs = [
    { id: 'summary', label: 'Summary & Overview', icon: FileText },
    { id: 'hashes', label: 'Hashes & File Details', icon: Hash },
    { id: 'strings', label: `Strings & IOCs (${strings.counts?.total || 0})`, icon: Binary },
    { id: 'yara', label: `YARA Rules (${yara.match_count || 0})`, icon: ShieldAlert },
    { id: 'metadata', label: 'Format Forensics', icon: Layers },
    { id: 'json', label: 'Raw JSON Report', icon: Code2 },
  ];

  return (
    <div className="w-full space-y-6">
      {/* Top Banner Card */}
      <div className="rounded-xl border border-slate-800 bg-[#0c1220] p-6 shadow-xl relative overflow-hidden">
        {/* Accent glow line based on verdict */}
        <div className={`absolute top-0 left-0 right-0 h-1 ${
          summary.verdict === 'likely_malicious' 
            ? 'bg-rose-500' 
            : summary.verdict === 'suspicious' 
            ? 'bg-amber-500' 
            : 'bg-cyan-500'
        }`} />

        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs font-mono text-slate-500">SAMPLE ANALYSIS REPORT</span>
              <span className="text-slate-600">•</span>
              <span className="text-xs font-mono text-cyan-400">ID: {report.analysis_id?.slice(0, 12)}</span>
              <button 
                onClick={() => handleCopy(report.analysis_id, 'id')}
                className="text-slate-500 hover:text-slate-300"
                title="Copy Analysis ID"
              >
                {copiedKey === 'id' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <h2 className="text-xl font-bold text-white tracking-tight break-all">
                {file.name || 'Unknown Sample'}
              </h2>
              <VerdictBadge verdict={summary.verdict} size="lg" />
              <FileTypeBadge type={fileType.type} />
            </div>

            <div className="flex flex-wrap items-center gap-4 text-xs font-mono text-slate-400 pt-1">
              <span>Size: <strong className="text-slate-200">{formatBytes(file.size_bytes)}</strong></span>
              <span>•</span>
              <span>Duration: <strong className="text-slate-200">{report.analysis_duration_ms || 0} ms</strong></span>
              <span>•</span>
              <span>Analyzed: <strong className="text-slate-200">{formatDate(report.analyzed_at_utc)}</strong></span>
            </div>
          </div>

          {/* Action buttons */}
          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            {report.analysis_id && (
              <button
                onClick={() => downloadExportReport(report.analysis_id, file.name)}
                className="flex items-center space-x-1.5 px-3 py-2 rounded-lg bg-slate-800/80 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700 transition-colors cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Export JSON</span>
              </button>
            )}

            {onNewAnalysis && (
              <button
                onClick={onNewAnalysis}
                className="flex items-center space-x-1.5 px-3.5 py-2 rounded-lg bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white text-xs font-semibold shadow-md shadow-cyan-950 transition-all cursor-pointer"
              >
                <span>New Analysis</span>
              </button>
            )}
          </div>
        </div>

        {/* Static Heuristic Notice */}
        <div className="mt-4 pt-3 border-t border-slate-800/80 flex items-center justify-between text-xs text-slate-400">
          <div className="flex items-center space-x-2">
            <Info className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            <span>
              <strong>Forensic Scope:</strong> Static signature and heuristic inspection. No executable code was executed during this analysis.
            </span>
          </div>
          {fileInfo.entropy !== undefined && (
            <div className="font-mono text-[11px] text-slate-400">
              Entropy: <span className={fileInfo.high_entropy ? 'text-amber-400 font-bold' : 'text-slate-200'}>{fileInfo.entropy}</span> / 8.0
            </div>
          )}
        </div>
      </div>

      {/* What the engine could not do: shown only when it reported something */}
      {(errors.length > 0 || warnings.length > 0) && (
        <div role="status" className="p-4 rounded-xl border border-amber-800/60 bg-amber-950/20 space-y-2">
          <div className="flex items-center space-x-2 text-xs font-semibold text-amber-200">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
            <span>
              {report.status === 'partial' || report.status === 'error'
                ? 'This analysis is incomplete.'
                : 'The engine reported problems during this analysis.'}
              {' '}{errors.length > 0 && `${errors.length} error${errors.length === 1 ? '' : 's'}`}
              {errors.length > 0 && warnings.length > 0 && ', '}
              {warnings.length > 0 && `${warnings.length} warning${warnings.length === 1 ? '' : 's'}`}
            </span>
          </div>
          <ul className="list-disc pl-6 space-y-1 text-xs break-words">
            {errors.map((item, index) => (
              <li key={`e${index}`} className="text-rose-300">
                {typeof item === 'string'
                  ? item
                  : [item.stage, item.error_type, item.message].filter(Boolean).join(': ')}
              </li>
            ))}
            {warnings.map((item, index) => (
              <li key={`w${index}`} className="text-amber-200">{String(item)}</li>
            ))}
          </ul>
        </div>
      )}

      {/* Tabs Bar */}
      <div className="flex border-b border-slate-800 space-x-2 overflow-x-auto pb-1">
        {tabs.map((tab) => {
          const Icon = tab.icon;
          const isActive = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={`flex items-center space-x-2 px-4 py-2.5 rounded-t-lg text-xs font-medium transition-colors border-b-2 whitespace-nowrap cursor-pointer ${
                isActive
                  ? 'border-cyan-400 text-cyan-300 bg-slate-900/60'
                  : 'border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-900/30'
              }`}
            >
              <Icon className="w-4 h-4" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {/* TAB CONTENT: Summary & Overview */}
      {activeTab === 'summary' && (
        <div className="space-y-6">
          {/* Quick Metrics Grid */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            <div className="p-4 rounded-xl bg-[#0c1220] border border-slate-800/80">
              <span className="text-[11px] font-mono uppercase text-slate-400">Primary Verdict</span>
              <div className="mt-2 flex items-center">
                <VerdictBadge verdict={summary.verdict} />
              </div>
              <span className="text-[10px] text-slate-500 font-mono mt-2 block">
                Basis: {summary.verdict_basis || 'YARA severity'}
              </span>
            </div>

            <div className="p-4 rounded-xl bg-[#0c1220] border border-slate-800/80">
              <span className="text-[11px] font-mono uppercase text-slate-400">YARA Matched Rules</span>
              <div className="mt-2 text-2xl font-bold text-white font-mono">
                {summary.yara_match_count ?? 0}
              </div>
              <span className="text-[10px] text-slate-500 font-mono mt-1 block">
                Across {yara.rule_count || 23} total signatures
              </span>
            </div>

            <div className="p-4 rounded-xl bg-[#0c1220] border border-slate-800/80">
              <span className="text-[11px] font-mono uppercase text-slate-400">IOCs & Indicators</span>
              <div className="mt-2 text-2xl font-bold text-cyan-400 font-mono">
                {totalIocs}
              </div>
              <span className="text-[10px] text-slate-500 font-mono mt-1 block">
                URLs, IPs, Domains & Keys
              </span>
            </div>

            <div className="p-4 rounded-xl bg-[#0c1220] border border-slate-800/80">
              <span className="text-[11px] font-mono uppercase text-slate-400">Shannon Entropy</span>
              <div className="mt-2 text-2xl font-bold font-mono">
                <span className={fileInfo.high_entropy ? 'text-amber-400' : 'text-slate-100'}>
                  {fileInfo.entropy || 'N/A'}
                </span>
              </div>
              <span className="text-[10px] font-mono mt-1 block text-slate-500">
                {fileInfo.high_entropy ? 'Likely Packed / Encrypted' : 'Normal code distribution'}
              </span>
            </div>
          </div>

          {/* Evidence-based Triage Sections */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Confirmed Observations */}
            <div className="p-5 rounded-xl bg-[#0c1220] border border-slate-800/80 space-y-3">
              <div className="flex items-center space-x-2 text-cyan-400">
                <Check className="w-4 h-4" />
                <h4 className="text-xs font-bold uppercase tracking-wider font-mono">
                  Confirmed Observations
                </h4>
              </div>
              <ul className="text-xs text-slate-300 space-y-2 list-disc list-inside">
                <li>Magic header matches format: <strong className="text-white">{fileType.description || fileType.type}</strong></li>
                <li>Actual file size: <strong className="text-white">{formatBytes(file.size_bytes)}</strong> ({file.size_bytes} bytes)</li>
                <li>Shannon entropy measured at <strong className="text-white">{fileInfo.entropy}</strong> / 8.0</li>
                {metadata.compile_timestamp_utc && (
                  <li>Compilation header timestamp: <strong className="text-white">{formatDate(metadata.compile_timestamp_utc)}</strong></li>
                )}
                {metadata.machine && (
                  <li>Target architecture: <strong className="text-white">{metadata.machine} ({metadata.is_64bit ? '64-bit' : '32-bit'})</strong></li>
                )}
                {metadata.subsystem && (
                  <li>Subsystem: <strong className="text-white">{metadata.subsystem}</strong></li>
                )}
                <li>Total printable strings discovered: <strong className="text-white">{strings.counts?.total || 0}</strong></li>
              </ul>
            </div>

            {/* Suspicious Indicators */}
            <div className="p-5 rounded-xl bg-[#0c1220] border border-slate-800/80 space-y-3">
              <div className="flex items-center space-x-2 text-amber-400">
                <AlertTriangle className="w-4 h-4" />
                <h4 className="text-xs font-bold uppercase tracking-wider font-mono">
                  Suspicious Indicators
                </h4>
              </div>
              {summary.matched_rules && summary.matched_rules.length > 0 ? (
                <div className="space-y-2">
                  <p className="text-xs text-slate-300">
                    Matched YARA Heuristic Rules:
                  </p>
                  <div className="flex flex-wrap gap-1.5">
                    {summary.matched_rules.map((r) => (
                      <span key={r} className="text-xs font-mono px-2 py-0.5 rounded bg-rose-950/60 text-rose-300 border border-rose-800/50">
                        {r}
                      </span>
                    ))}
                  </div>
                </div>
              ) : (
                <p className="text-xs text-slate-400 italic">
                  No YARA rule signatures triggered.
                </p>
              )}

              {summary.suspicious_api_categories && summary.suspicious_api_categories.length > 0 && (
                <div className="space-y-1.5 pt-2">
                  <p className="text-xs text-slate-300">Suspicious API Categories:</p>
                  <div className="flex flex-wrap gap-1">
                    {summary.suspicious_api_categories.map((c) => (
                      <span key={c} className="text-[11px] font-mono px-2 py-0.5 rounded bg-amber-950/40 text-amber-300 border border-amber-800/40">
                        {c.replace('_', ' ')}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {fileInfo.high_entropy && (
                <div className="text-xs text-amber-400 bg-amber-950/20 p-2 rounded border border-amber-900/40">
                  Whole-file entropy exceeds 7.2 threshold. High likelihood of packer or obfuscation.
                </div>
              )}
            </div>

            {/* Undetermined Runtime Behavior */}
            <div className="p-5 rounded-xl bg-[#0c1220] border border-slate-800/80 space-y-3">
              <div className="flex items-center space-x-2 text-slate-400">
                <Info className="w-4 h-4" />
                <h4 className="text-xs font-bold uppercase tracking-wider font-mono">
                  Undetermined Behaviors
                </h4>
              </div>
              <p className="text-xs text-slate-400 leading-relaxed">
                Static analysis alone cannot confirm:
              </p>
              <ul className="text-xs text-slate-400 space-y-1.5 list-disc list-inside">
                <li>Live C2 network traffic & DNS callbacks</li>
                <li>Actual runtime process injection / code hollow</li>
                <li>Registry persistence installation</li>
                <li>Dynamic unpacker or in-memory shellcode execution</li>
              </ul>
              <div className="pt-2 text-[11px] text-cyan-400 font-mono">
                → Requires Milestone 2 Dynamic Sandbox
              </div>
            </div>
          </div>

          {/* Stage Timings Breakdown */}
          {report.stage_timings_ms && (
            <div className="p-5 rounded-xl bg-[#0c1220] border border-slate-800/80">
              <h4 className="text-xs font-mono uppercase text-slate-400 mb-3 flex items-center space-x-2">
                <Clock className="w-3.5 h-3.5 text-cyan-400" />
                <span>Engine Pipeline Execution Timings</span>
              </h4>
              <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-6 gap-3">
                {Object.entries(report.stage_timings_ms).map(([stage, ms]) => (
                  <div key={stage} className="p-2.5 rounded-lg bg-slate-900/80 border border-slate-800 text-center">
                    <span className="text-[10px] font-mono uppercase text-slate-500 block truncate">{stage}</span>
                    <span className="text-xs font-mono font-bold text-slate-200 mt-1 block">{ms} ms</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB CONTENT: Hashes & File Details */}
      {activeTab === 'hashes' && (
        <div className="space-y-6">
          {/* Hashes Card */}
          <div className="p-5 rounded-xl bg-[#0c1220] border border-slate-800/80 space-y-4">
            <h3 className="text-sm font-semibold text-white flex items-center space-x-2">
              <Hash className="w-4 h-4 text-cyan-400" />
              <span>Cryptographic File Hashes</span>
            </h3>

            <div className="space-y-3 font-mono">
              {/* SHA-256 */}
              <div className="p-3 rounded-lg bg-slate-900/80 border border-slate-800 flex items-center justify-between">
                <div className="min-w-0 pr-4">
                  <span className="text-[11px] text-slate-500 block uppercase font-sans font-semibold">SHA-256 (Primary Identifier)</span>
                  <span className="text-xs text-cyan-300 break-all select-all font-mono">{hashes.sha256 || 'N/A'}</span>
                </div>
                <button
                  onClick={() => handleCopy(hashes.sha256, 'sha256')}
                  className="p-2 rounded hover:bg-slate-800 text-slate-400 hover:text-white transition-colors shrink-0"
                  title="Copy SHA-256"
                >
                  {copiedKey === 'sha256' ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                </button>
              </div>

              {/* SHA-1 */}
              <div className="p-3 rounded-lg bg-slate-900/80 border border-slate-800 flex items-center justify-between">
                <div className="min-w-0 pr-4">
                  <span className="text-[11px] text-slate-500 block uppercase font-sans font-semibold">SHA-1</span>
                  <span className="text-xs text-slate-300 break-all select-all font-mono">{hashes.sha1 || 'N/A'}</span>
                </div>
                <button
                  onClick={() => handleCopy(hashes.sha1, 'sha1')}
                  className="p-2 rounded hover:bg-slate-800 text-slate-400 hover:text-white transition-colors shrink-0"
                  title="Copy SHA-1"
                >
                  {copiedKey === 'sha1' ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                </button>
              </div>

              {/* MD5 */}
              <div className="p-3 rounded-lg bg-slate-900/80 border border-slate-800 flex items-center justify-between">
                <div className="min-w-0 pr-4">
                  <span className="text-[11px] text-slate-500 block uppercase font-sans font-semibold">MD5</span>
                  <span className="text-xs text-slate-300 break-all select-all font-mono">{hashes.md5 || 'N/A'}</span>
                </div>
                <button
                  onClick={() => handleCopy(hashes.md5, 'md5')}
                  className="p-2 rounded hover:bg-slate-800 text-slate-400 hover:text-white transition-colors shrink-0"
                  title="Copy MD5"
                >
                  {copiedKey === 'md5' ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                </button>
              </div>
            </div>
          </div>

          {/* File Properties Table */}
          <div className="p-5 rounded-xl bg-[#0c1220] border border-slate-800/80">
            <h3 className="text-sm font-semibold text-white mb-4 flex items-center space-x-2">
              <FileText className="w-4 h-4 text-cyan-400" />
              <span>File System & Detection Metadata</span>
            </h3>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
              <div className="space-y-2">
                <div className="flex justify-between py-1.5 border-b border-slate-800/60">
                  <span className="text-slate-400">Original Filename:</span>
                  <span className="text-slate-200 font-mono font-medium">{file.name}</span>
                </div>
                <div className="flex justify-between py-1.5 border-b border-slate-800/60">
                  <span className="text-slate-400">Declared Extension:</span>
                  <span className="text-slate-200 font-mono">{fileType.declared_extension || 'None'}</span>
                </div>
                <div className="flex justify-between py-1.5 border-b border-slate-800/60">
                  <span className="text-slate-400">Extension Mismatch:</span>
                  <span className={fileType.extension_mismatch ? 'text-rose-400 font-bold' : 'text-emerald-400 font-medium'}>
                    {fileType.extension_mismatch ? 'YES (Suspicious spoofing attempt)' : 'No (Matches detected type)'}
                  </span>
                </div>
                <div className="flex justify-between py-1.5 border-b border-slate-800/60">
                  <span className="text-slate-400">Detected Format:</span>
                  <span className="text-cyan-300 font-mono font-medium">{fileType.description || fileType.type}</span>
                </div>
                <div className="flex justify-between py-1.5 border-b border-slate-800/60">
                  <span className="text-slate-400">MIME Type:</span>
                  <span className="text-slate-300 font-mono">{fileType.mime || 'application/octet-stream'}</span>
                </div>
              </div>

              <div className="space-y-2">
                <div className="flex justify-between py-1.5 border-b border-slate-800/60">
                  <span className="text-slate-400">File Size (Exact):</span>
                  <span className="text-slate-200 font-mono">{file.size_bytes} bytes</span>
                </div>
                <div className="flex justify-between py-1.5 border-b border-slate-800/60">
                  <span className="text-slate-400">High Entropy Flag:</span>
                  <span className={fileInfo.high_entropy ? 'text-amber-400 font-bold' : 'text-slate-300 font-mono'}>
                    {fileInfo.high_entropy ? 'TRUE (> 7.2 threshold)' : 'FALSE'}
                  </span>
                </div>
                <div className="flex justify-between py-1.5 border-b border-slate-800/60">
                  <span className="text-slate-400">Modified UTC:</span>
                  <span className="text-slate-300 font-mono">{formatDate(fileInfo.modified_utc)}</span>
                </div>
                <div className="flex justify-between py-1.5 border-b border-slate-800/60">
                  <span className="text-slate-400">Creation / CTime UTC:</span>
                  <span className="text-slate-300 font-mono">{formatDate(fileInfo.ctime_utc)}</span>
                </div>
                <div className="flex justify-between py-1.5 border-b border-slate-800/60">
                  <span className="text-slate-400">Permissions (Octal):</span>
                  <span className="text-slate-300 font-mono">{fileInfo.permissions_octal || '0o644'}</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB CONTENT: Extracted Strings & IOCs */}
      {activeTab === 'strings' && (
        <div className="space-y-6">
          {/* IOCs Category Showcase */}
          {totalIocs > 0 && (
            <div className="p-5 rounded-xl bg-[#0c1220] border border-cyan-800/40 space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-cyan-300 flex items-center space-x-2">
                  <ExternalLink className="w-4 h-4 text-cyan-400" />
                  <span>Extracted Indicators of Compromise (IoCs) ({totalIocs})</span>
                </h3>
                <span className="text-xs font-mono text-slate-400">Extracted from printable strings</span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {Object.entries(iocs).map(([kind, items]) => {
                  if (!Array.isArray(items) || items.length === 0) return null;
                  return (
                    <div key={kind} className="p-3.5 rounded-lg bg-slate-900/80 border border-slate-800 space-y-2">
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-mono uppercase font-bold text-slate-300">
                          {kind.replace('_', ' ')} ({items.length})
                        </span>
                      </div>
                      <div className="max-h-36 overflow-y-auto space-y-1 pr-1 font-mono text-[11px]">
                        {items.map((item, idx) => (
                          <div key={idx} className="flex items-center justify-between p-1.5 rounded bg-slate-950/60 border border-slate-800/60">
                            <span className="text-cyan-300 truncate mr-2 select-all">{item.value || item}</span>
                            <button
                              onClick={() => handleCopy(item.value || item, `ioc_${kind}_${idx}`)}
                              className="text-slate-500 hover:text-slate-300 shrink-0"
                              title="Copy IoC"
                            >
                              {copiedKey === `ioc_${kind}_${idx}` ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                            </button>
                          </div>
                        ))}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {/* Suspicious APIs */}
          {Object.keys(suspiciousApis).length > 0 && (
            <div className="p-5 rounded-xl bg-[#0c1220] border border-amber-800/40 space-y-3">
              <h3 className="text-sm font-semibold text-amber-300 flex items-center space-x-2">
                <AlertTriangle className="w-4 h-4 text-amber-400" />
                <span>Suspicious System APIs Discovered</span>
              </h3>
              <p className="text-xs text-slate-400">
                String-level API names referenced in binary data. Note: static references are suspicious indicators, not definitive proof of runtime execution.
              </p>

              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 pt-2">
                {Object.entries(suspiciousApis).map(([category, apis]) => (
                  <div key={category} className="p-3 rounded-lg bg-slate-900/80 border border-slate-800">
                    <span className="text-[11px] font-mono uppercase text-amber-400 font-bold block mb-2">
                      {category.replace('_', ' ')} ({apis.length})
                    </span>
                    <div className="space-y-1 font-mono text-xs text-slate-200">
                      {apis.map((a, i) => (
                        <div key={i} className="truncate select-all bg-slate-950/40 px-1.5 py-0.5 rounded">
                          {a.value || a}
                        </div>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Readable Strings Explorer */}
          <div className="p-5 rounded-xl bg-[#0c1220] border border-slate-800/80 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-white">Printable Strings Explorer</h3>
                <p className="text-xs text-slate-400 font-mono">
                  {strings.counts?.total > (strings.returned_limit || totalFilteredStrings)
                    ? `Extracted: ${strings.counts.total} | Retained for detailed inspection: ${strings.returned_limit || totalFilteredStrings} (${totalFilteredStrings} matching)`
                    : `${totalFilteredStrings} matching strings (Extracted: ${strings.counts?.total ?? totalFilteredStrings})`}
                </p>
              </div>

              {/* Filters */}
              <div className="flex items-center space-x-2">
                <div className="relative">
                  <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-2.5" />
                  <input
                    type="text"
                    value={stringsSearch}
                    onChange={(e) => setStringsSearch(e.target.value)}
                    placeholder="Search strings..."
                    className="pl-8 pr-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 w-48 font-mono"
                  />
                </div>

                <select
                  value={stringsEncoding}
                  onChange={(e) => {
                    setStringsEncoding(e.target.value);
                    setStringsPage(0);
                  }}
                  className="px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-300 focus:outline-none font-mono"
                >
                  <option value="all">All Encodings</option>
                  <option value="ascii">ASCII Only</option>
                  <option value="utf16">UTF-16LE Only</option>
                </select>
              </div>
            </div>

            {/* Strings Table (Paginated, max 100 DOM rows/page) */}
            <div className="max-h-96 overflow-y-auto rounded-lg border border-slate-800 bg-[#090d16]">
              {stringsLoading ? (
                <div className="p-8 flex items-center justify-center space-x-2 text-xs font-mono text-cyan-400">
                  <Loader2 className="w-4 h-4 animate-spin" />
                  <span>Loading paginated strings...</span>
                </div>
              ) : stringsError ? (
                <div className="p-6 text-center text-xs text-rose-400 font-mono">
                  {stringsError}
                </div>
              ) : displayedStrings.length > 0 ? (
                <table className="w-full text-left font-mono text-xs">
                  <thead className="bg-slate-900/80 sticky top-0 border-b border-slate-800 text-[11px] text-slate-400 uppercase">
                    <tr>
                      <th className="py-2 px-3 w-28">Offset</th>
                      <th className="py-2 px-3 w-24">Encoding</th>
                      <th className="py-2 px-3">String Value</th>
                      <th className="py-2 px-3 w-12 text-center">Copy</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {displayedStrings.map((str, idx) => (
                      <tr key={`${stringsPage}_${idx}`} className="hover:bg-slate-900/40 transition-colors">
                        <td className="py-1.5 px-3 text-cyan-400/80 select-all">
                          0x{str.offset !== null && str.offset !== undefined ? str.offset.toString(16).toUpperCase() : '00'}
                        </td>
                        <td className="py-1.5 px-3 text-slate-500">
                          {str.encoding || 'ASCII'}
                        </td>
                        <td className="py-1.5 px-3 text-slate-200 break-all select-all">
                          {str.value}
                        </td>
                        <td className="py-1.5 px-3 text-center">
                          <button
                            onClick={() => handleCopy(str.value, `str_${stringsPage}_${idx}`)}
                            className="text-slate-500 hover:text-slate-300"
                            title="Copy string"
                            aria-label="Copy string"
                          >
                            {copiedKey === `str_${stringsPage}_${idx}` ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <div className="p-8 text-center text-xs text-slate-500">
                  {stringsSearch ? `No strings found matching filter "${stringsSearch}".` : 'No printable strings extracted.'}
                </div>
              )}
            </div>
            {totalFilteredStrings > 0 && (
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-[11px] font-mono text-slate-400 pt-1">
                <span>
                  Showing {stringsPage * STRINGS_PAGE_SIZE + 1}–{Math.min((stringsPage + 1) * STRINGS_PAGE_SIZE, totalFilteredStrings)} of {totalFilteredStrings}
                </span>
                <div className="flex items-center space-x-2">
                  <button
                    type="button"
                    onClick={() => setStringsPage((p) => Math.max(0, p - 1))}
                    disabled={stringsPage === 0 || stringsLoading}
                    className="inline-flex items-center space-x-1 px-2.5 py-1 rounded bg-slate-900 border border-slate-700 hover:border-slate-500 disabled:opacity-40 cursor-pointer"
                  >
                    <ChevronLeft className="w-3.5 h-3.5" />
                    <span>Prev</span>
                  </button>
                  <span>Page {stringsPage + 1} / {totalPages}</span>
                  <button
                    type="button"
                    onClick={() => setStringsPage((p) => Math.min(totalPages - 1, p + 1))}
                    disabled={stringsPage + 1 >= totalPages || stringsLoading}
                    className="inline-flex items-center space-x-1 px-2.5 py-1 rounded bg-slate-900 border border-slate-700 hover:border-slate-500 disabled:opacity-40 cursor-pointer"
                  >
                    <span>Next</span>
                    <ChevronRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB CONTENT: YARA Detections */}
      {activeTab === 'yara' && (
        <div className="space-y-6">
          <div className="p-5 rounded-xl bg-[#0c1220] border border-slate-800/80 space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-sm font-semibold text-white flex items-center space-x-2">
                  <ShieldAlert className="w-4 h-4 text-cyan-400" />
                  <span>YARA Signature Rule Matches ({yara.match_count || 0})</span>
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Engine: <span className="font-mono text-slate-300">{yara.engine || 'yara-python'}</span> • Active rules scanned: <span className="font-mono text-cyan-400">{yara.rule_count || 23}</span>
                </p>
              </div>

              <div className="text-xs font-mono text-slate-400">
                Loaded Files: {yara.rule_files_loaded?.length || 0}
              </div>
            </div>

            {yara.matches && yara.matches.length > 0 ? (
              <div className="space-y-4 pt-2">
                {yara.matches.map((match, idx) => (
                  <div key={idx} className="p-4 rounded-xl bg-slate-900/80 border border-slate-800 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-2.5">
                      <div className="flex items-center space-x-2">
                        <span className="text-sm font-mono font-bold text-white">
                          {match.rule}
                        </span>
                        <SeverityBadge severity={match.severity} />
                      </div>
                      <div className="flex items-center space-x-2 text-xs font-mono text-slate-400">
                        <span>Target: <strong className="text-slate-300">{match.target || 'file'}</strong></span>
                        <span>•</span>
                        <span>Hits: <strong className="text-cyan-400">{match.string_hit_total || 0}</strong></span>
                      </div>
                    </div>

                    {match.description && (
                      <p className="text-xs text-slate-300">
                        {match.description}
                      </p>
                    )}

                    {/* Matched String Hits */}
                    {match.string_hits && match.string_hits.length > 0 && (
                      <div className="space-y-1.5 pt-1">
                        <span className="text-[11px] font-mono uppercase text-slate-500">Matched Signature Strings:</span>
                        <div className="space-y-1 font-mono text-xs">
                          {match.string_hits.map((hit, hIdx) => (
                            <div key={hIdx} className="flex items-center justify-between p-2 rounded bg-slate-950/80 border border-slate-800/60">
                              <div className="flex items-center space-x-3 truncate">
                                <span className="text-amber-400 font-semibold">{hit.identifier}</span>
                                <span className="text-slate-500">@ 0x{hit.offset?.toString(16).toUpperCase()}</span>
                                <span className="text-slate-300 truncate">"{hit.data_preview}"</span>
                              </div>
                              <button
                                onClick={() => handleCopy(hit.data_preview, `hit_${idx}_${hIdx}`)}
                                className="text-slate-500 hover:text-slate-300 ml-2"
                                title="Copy string hit"
                              >
                                {copiedKey === `hit_${idx}_${hIdx}` ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                              </button>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            ) : (
              /* Meaningful Empty State */
              <div className="p-8 text-center rounded-xl bg-slate-900/40 border border-slate-800 space-y-3">
                <div className="w-12 h-12 mx-auto rounded-full bg-emerald-950/50 border border-emerald-800/40 flex items-center justify-center text-emerald-400">
                  <ShieldCheck className="w-6 h-6" />
                </div>
                <h4 className="text-sm font-semibold text-slate-200">
                  No YARA Rule Signatures Matched
                </h4>
                <p className="text-xs text-slate-400 max-w-md mx-auto leading-relaxed">
                  The sample did not trigger any of the {yara.rule_count || 23} compiled YARA detection rules.
                  <br />
                  <strong className="text-slate-300 mt-2 block">
                    Important Forensic Note: "No detections" does not prove a sample is benign. Sophisticated malware frequently employs novel bytecode patterns or dynamic payload downloads.
                  </strong>
                </p>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB CONTENT: Format Forensics (Metadata) */}
      {activeTab === 'metadata' && (
        <div className="space-y-6">
          <div className="p-5 rounded-xl bg-[#0c1220] border border-slate-800/80 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-white flex items-center space-x-2">
                <Layers className="w-4 h-4 text-cyan-400" />
                <span>Format-Specific Disassembly & Metadata ({fileType.type?.toUpperCase()})</span>
              </h3>
              <span className="text-xs font-mono text-cyan-400">{fileType.description}</span>
            </div>

            {/* PE Format Sections */}
            {metadata.sections && metadata.sections.length > 0 && (
              <div className="space-y-3 pt-2">
                <h4 className="text-xs font-mono uppercase text-slate-400">PE Binary Sections</h4>
                <div className="overflow-x-auto rounded-lg border border-slate-800">
                  <table className="w-full text-left font-mono text-xs">
                    <thead className="bg-slate-900 text-slate-400 border-b border-slate-800 text-[11px]">
                      <tr>
                        <th className="p-2.5">Section</th>
                        <th className="p-2.5">Virtual Addr</th>
                        <th className="p-2.5">Raw Size</th>
                        <th className="p-2.5">Entropy</th>
                        <th className="p-2.5">Characteristics</th>
                        <th className="p-2.5">Flags</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {metadata.sections.map((sec, idx) => (
                        <tr key={idx} className="hover:bg-slate-900/40">
                          <td className="p-2.5 font-bold text-cyan-300">{sec.name}</td>
                          <td className="p-2.5 text-slate-400">{sec.virtual_address}</td>
                          <td className="p-2.5 text-slate-300">{sec.raw_size} B</td>
                          <td className="p-2.5">
                            <span className={sec.entropy > 7.0 ? 'text-amber-400 font-bold' : 'text-slate-300'}>
                              {sec.entropy?.toFixed(3)}
                            </span>
                          </td>
                          <td className="p-2.5 text-slate-400">{sec.characteristics}</td>
                          <td className="p-2.5 text-[11px]">
                            <span className="text-emerald-400">{sec.readable ? 'R ' : ''}</span>
                            <span className="text-amber-400">{sec.writable ? 'W ' : ''}</span>
                            <span className="text-rose-400">{sec.executable ? 'X ' : ''}</span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {/* PE Imports */}
            {metadata.imports && metadata.imports.length > 0 && (
              <div className="space-y-3 pt-4">
                <h4 className="text-xs font-mono uppercase text-slate-400">
                  Imported DLLs & Functions ({metadata.import_dll_count || metadata.imports.length} DLLs)
                </h4>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {metadata.imports.map((imp, idx) => (
                    <div key={idx} className="p-3 rounded-lg bg-slate-900/80 border border-slate-800">
                      <div className="text-xs font-mono font-bold text-cyan-400 mb-1.5 flex justify-between">
                        <span>{imp.dll}</span>
                        <span className="text-slate-500 font-normal">{(imp.functions || []).length} symbols</span>
                      </div>
                      <div className="max-h-28 overflow-y-auto font-mono text-[11px] text-slate-300 space-y-0.5">
                        {(imp.functions || []).map((fn, fIdx) => (
                          <div key={fIdx} className="truncate select-all">{fn.name || `Ordinal ${fn.ordinal}`}</div>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Fallback for other formats or empty metadata */}
            {(!metadata.sections || metadata.sections.length === 0) && (
              <div className="p-4 rounded-lg bg-slate-900/60 border border-slate-800 font-mono text-xs text-slate-300">
                <pre className="whitespace-pre-wrap">{JSON.stringify(metadata, null, 2)}</pre>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB CONTENT: Raw JSON Report */}
      {activeTab === 'json' && (
        <div className="space-y-4">
          <div className="p-5 rounded-xl bg-[#0c1220] border border-slate-800/80 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-white flex items-center space-x-2">
                <Code2 className="w-4 h-4 text-cyan-400" />
                <span>Raw Static Analysis JSON Report</span>
              </h3>
              <button
                onClick={handleCopyJson}
                className="flex items-center space-x-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-200 border border-slate-700 transition-colors"
              >
                {jsonCopied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{jsonCopied ? 'Copied JSON' : 'Copy All JSON'}</span>
              </button>
            </div>

            <div className="max-h-[600px] overflow-auto rounded-lg border border-slate-800 bg-[#080c14] p-4 font-mono text-xs text-slate-300">
              <pre className="whitespace-pre-wrap select-all">{JSON.stringify(report, null, 2)}</pre>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
