import React, { useState } from 'react';
import { 
  ShieldCheck, 
  Database, 
  Terminal, 
  FileCode, 
  RefreshCw,
  CheckCircle2,
  Gauge
} from 'lucide-react';
import { fetchModules } from '../api';
import { useApi } from '../hooks/useApi';
import { formatBytes } from '../utils';

export default function SettingsView({ health, onRefreshHealth, stats }) {
  const [message] = useState(null);
  const modules = useApi(fetchModules, []);
  const limits = health?.upload_limits_bytes || {};
  const limitText = (kind) => (limits[kind] ? `${formatBytes(limits[kind])} (${limits[kind].toLocaleString()} bytes)` : 'unknown');

  const engineConfig = [
    { key: 'Max Upload File Size', val: limitText('file') },
    { key: 'Analysis Time Budget', val: '300 seconds' },
    { key: 'Shannon Entropy Threshold', val: '7.2 / 8.0 (Packed / Encrypted Trigger)' },
    { key: 'Printable String Minimum Length', val: '4 characters' },
    { key: 'Maximum Strings Extracted', val: '1,000 strings per encoding' },
    { key: 'YARA Scan Timeout', val: '60 seconds' },
    { key: 'Format Support Parsers', val: 'PE, ELF, PDF, APK, ZIP' },
  ];

  const ruleFiles = health?.rule_files || [];

  return (
    <div className="space-y-8 max-w-7xl mx-auto">
      {/* Header */}
      <div className="border-b border-slate-800 pb-4">
        <h1 className="text-xl font-bold text-white tracking-tight flex items-center space-x-2">
          <span>Platform & Engine Settings</span>
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Inspection parameters, YARA signature repositories, database diagnostics, and environment configuration.
        </p>
      </div>

      {message && (
        <div className="p-3 rounded-lg bg-emerald-950/40 border border-emerald-800/60 text-emerald-300 text-xs flex items-center space-x-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{message}</span>
        </div>
      )}

      {/* Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Engine Configuration */}
        <div className="p-6 rounded-xl bg-[#0c1220] border border-slate-800 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h3 className="text-sm font-semibold text-white flex items-center space-x-2">
              <Terminal className="w-4 h-4 text-cyan-400" />
              <span>Static Engine Parameters</span>
            </h3>
            <span className="text-xs font-mono text-cyan-400">v1.0.0</span>
          </div>

          <div className="divide-y divide-slate-800/60 font-mono text-xs">
            {engineConfig.map((item, idx) => (
              <div key={idx} className="py-2.5 flex justify-between items-center">
                <span className="text-slate-400 font-sans">{item.key}:</span>
                <span className="text-slate-200 font-semibold">{item.val}</span>
              </div>
            ))}
          </div>
        </div>

        {/* YARA Signatures Status */}
        <div className="p-6 rounded-xl bg-[#0c1220] border border-slate-800 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h3 className="text-sm font-semibold text-white flex items-center space-x-2">
              <FileCode className="w-4 h-4 text-cyan-400" />
              <span>YARA Signatures Repository ({ruleFiles.length} files)</span>
            </h3>
            <button
              onClick={onRefreshHealth}
              className="text-slate-400 hover:text-white p-1 rounded"
              title="Reload Status"
            >
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>

          <p className="text-xs text-slate-400">
            Rules are loaded and compiled independently to guarantee single-rule failures do not halt the scanner:
          </p>

          <div className="space-y-2 font-mono text-xs">
            {ruleFiles.map((rf, idx) => (
              <div key={idx} className="p-2.5 rounded-lg bg-slate-900/80 border border-slate-800/80 flex items-center justify-between">
                <span className="text-cyan-300 font-medium">{rf}</span>
                <span className="text-[10px] text-emerald-400 font-mono px-2 py-0.5 rounded bg-emerald-950/60 border border-emerald-800/40">
                  COMPILED & ACTIVE
                </span>
              </div>
            ))}
          </div>
        </div>

        {/* Database & Storage */}
        <div className="p-6 rounded-xl bg-[#0c1220] border border-slate-800 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h3 className="text-sm font-semibold text-white flex items-center space-x-2">
              <Database className="w-4 h-4 text-cyan-400" />
              <span>Forensic Vault & Storage</span>
            </h3>
            <span className="text-xs font-mono text-emerald-400">SQLite 3</span>
          </div>

          <div className="space-y-3 font-mono text-xs">
            <div className="p-3 rounded-lg bg-slate-900/80 border border-slate-800 space-y-1">
              <span className="text-slate-500 text-[10px] uppercase block font-sans">Primary Database</span>
              <span className="text-slate-200 select-all font-mono">data/investigations.db</span>
            </div>

            <div className="p-3 rounded-lg bg-slate-900/80 border border-slate-800 space-y-1">
              <span className="text-slate-500 text-[10px] uppercase block font-sans">Isolated Quarantine Directory</span>
              <span className="text-slate-200 select-all font-mono">data/quarantine_uploads/</span>
            </div>

            <div className="flex justify-between py-2 border-t border-slate-800/60 font-sans">
              <span className="text-slate-400">Stored Analysis Records:</span>
              <span className="font-mono text-white font-bold">{stats?.total_samples ?? 0} records</span>
            </div>

            <div className="flex justify-between py-2 border-t border-slate-800/60 font-sans">
              <span className="text-slate-400">Quarantine Retention:</span>
              <span className="font-mono text-cyan-300">{health?.quarantine_retention_hours ?? 168} hours</span>
            </div>
          </div>
        </div>

        {/* Modules and upload limits, as reported by the server */}
        <div className="p-6 rounded-xl bg-[#0c1220] border border-slate-800 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h3 className="text-sm font-semibold text-white flex items-center space-x-2">
              <Gauge className="w-4 h-4 text-cyan-400" />
              <span>Analysis Modules & Upload Limits</span>
            </h3>
          </div>
          <div className="space-y-2 font-mono text-xs">
            {modules.loading && <div className="text-slate-500">Loading...</div>}
            {modules.error && <div className="text-rose-400">Module status could not be loaded.</div>}
            {modules.data?.map((m) => (
              <div key={m.name} className="p-2.5 rounded-lg bg-slate-900/80 border border-slate-800/80 space-y-1">
                <div className="flex items-center justify-between">
                  <span className="text-cyan-300 font-medium">{m.name}</span>
                  <span className={`text-[10px] px-2 py-0.5 rounded border ${m.available
                    ? 'text-emerald-400 bg-emerald-950/60 border-emerald-800/40'
                    : 'text-amber-300 bg-amber-950/40 border-amber-800/40'}`}>
                    {m.available ? 'AVAILABLE' : 'UNAVAILABLE'}
                  </span>
                </div>
                {m.reason && <div className="text-[11px] text-slate-400 font-sans">{m.reason}</div>}
              </div>
            ))}
          </div>
          <div className="divide-y divide-slate-800/60 font-mono text-xs">
            {[['Files', 'file'], ['Network captures', 'pcap'], ['Disk images', 'disk_image']].map(([label, kind]) => (
              <div key={kind} className="py-2.5 flex justify-between items-center">
                <span className="text-slate-400 font-sans">{label} upload limit:</span>
                <span className="text-slate-200 font-semibold">{limitText(kind)}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Safety & Execution Policy */}
        <div className="p-6 rounded-xl bg-[#0c1220] border border-slate-800 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h3 className="text-sm font-semibold text-white flex items-center space-x-2">
              <ShieldCheck className="w-4 h-4 text-cyan-400" />
              <span>Security & Sandbox Containment Policy</span>
            </h3>
          </div>

          <ul className="text-xs text-slate-300 space-y-2.5 list-disc list-inside leading-relaxed">
            <li><strong className="text-white">Strict Non-Execution:</strong> Uploaded files are read strictly as data on this server; never executed or dynamically loaded. Dynamic analysis runs files only in a separately configured CAPE sandbox, after explicit confirmation.</li>
            <li><strong className="text-white">Isolated Quarantine:</strong> Files stored with randomized UUID prefixes and <code className="text-cyan-300">.quarantine</code> suffix outside the web server root.</li>
            <li><strong className="text-white">Path Traversal Protection:</strong> All upload filenames and quarantine references validated for strict directory containment.</li>
            <li><strong className="text-white">RBAC &amp; Safe Cleanup:</strong> Investigation deletion requires administrator role and removes associated quarantine artifacts.</li>
          </ul>
        </div>
      </div>
    </div>
  );
}
