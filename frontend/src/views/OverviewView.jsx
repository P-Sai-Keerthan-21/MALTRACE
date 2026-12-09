import React from 'react';
import { 
  ShieldAlert, 
  ShieldCheck, 
  FileSearch, 
  Clock, 
  ArrowRight, 
  Binary, 
  Cpu, 
  CheckCircle2, 
  Play,
  FileCode,
  Network,
  HardDrive,
  FileText,
  XCircle
} from 'lucide-react';
import { fetchCases, fetchModules } from '../api';
import { useApi } from '../hooks/useApi';
import { VerdictBadge, FileTypeBadge } from '../components/Badge';
import { formatBytes, formatDate, truncateHash } from '../utils';

const MODULE_LABELS = {
  static: 'Static Analysis',
  network: 'Network Captures',
  disk: 'Disk Images',
  dynamic: 'Dynamic Sandbox',
};

export default function OverviewView({ stats, onNavigate, onSelectInvestigation, bundledSamples, onRunSample, isLoadingSample }) {
  const recent = stats?.recent_investigations || [];
  const total = stats?.total_samples ?? 0;
  const malicious = stats?.malicious_samples ?? 0;
  const clean = stats?.clean_samples ?? 0;
  const active = stats?.active_jobs ?? 0;
  const byModule = stats?.jobs_by_module || {};
  const modules = useApi(fetchModules, []);
  const cases = useApi(() => fetchCases({ limit: 5 }), []);

  return (
    <div className="space-y-8 max-w-7xl mx-auto">
      {/* Hero Welcome Header */}
      <div className="rounded-2xl border border-slate-800 bg-gradient-to-br from-[#0c1322] via-[#0b101b] to-[#080c14] p-6 sm:p-8 shadow-2xl relative overflow-hidden">
        {/* Subtle grid background pattern */}
        <div className="absolute inset-0 bg-[linear-gradient(to_right,#1e293b08_1px,transparent_1px),linear-gradient(to_bottom,#1e293b08_1px,transparent_1px)] bg-[size:24px_24px]" />
        
        <div className="relative z-10 flex flex-col lg:flex-row lg:items-center justify-between gap-6">
          <div className="space-y-3 max-w-2xl">
            <div className="inline-flex items-center space-x-2 px-3 py-1 rounded-full bg-cyan-950/60 border border-cyan-800/60 text-cyan-400 text-xs font-mono font-medium">
              <span className="w-2 h-2 rounded-full bg-cyan-400 animate-ping mr-1" />
              NATIONAL CYBERCRIME FORENSIC PLATFORM
            </div>

            <h1 className="text-2xl sm:text-3xl font-extrabold text-white tracking-tight">
              Malware Investigation Centre
            </h1>

            <p className="text-sm text-slate-300 leading-relaxed">
              Automated malware triage, static binary dissection, cryptographic hash extraction, 
              printable string & IOC discovery, and heuristic YARA rule matching tailored for digital forensic investigators.
            </p>

            <div className="flex flex-wrap items-center gap-3 pt-2">
              <button
                onClick={() => onNavigate('static')}
                className="flex items-center space-x-2 px-5 py-2.5 rounded-xl bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white text-xs font-semibold shadow-lg shadow-cyan-950/80 transition-all cursor-pointer"
              >
                <Binary className="w-4 h-4" />
                <span>Start New Analysis</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>

              <button
                onClick={() => onNavigate('history')}
                className="flex items-center space-x-2 px-4 py-2.5 rounded-xl bg-slate-800/80 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700/80 transition-colors"
              >
                <Clock className="w-4 h-4" />
                <span>View All Investigations</span>
              </button>
            </div>
          </div>

          {/* Module availability, as reported by the server */}
          <div className="bg-[#090e18]/80 border border-slate-800/80 rounded-xl p-4.5 space-y-2.5 text-xs font-mono shrink-0 lg:w-72">
            <span className="text-slate-400 font-sans font-semibold uppercase text-[11px] block tracking-wider">
              Analysis Modules on This Server
            </span>
            {modules.loading && <div className="text-slate-500">Checking...</div>}
            {modules.error && <div className="text-rose-400">Module status could not be loaded.</div>}
            {modules.data?.map((m) => (
              <div key={m.name} className="flex items-center justify-between text-slate-300" title={m.reason || undefined}>
                <span className={`flex items-center ${m.available ? 'text-cyan-400' : 'text-slate-500'}`}>
                  {m.available
                    ? <CheckCircle2 className="w-3.5 h-3.5 mr-1.5 text-emerald-400" />
                    : <XCircle className="w-3.5 h-3.5 mr-1.5 text-slate-500" />}
                  {MODULE_LABELS[m.name] || m.name}
                </span>
                <span className={`text-[10px] px-1.5 py-0.5 rounded border ${m.available
                  ? 'text-emerald-400 bg-emerald-950/60 border-emerald-800/40'
                  : 'text-slate-400 bg-slate-900 border-slate-700'}`}>
                  {m.available ? 'AVAILABLE' : 'NOT SET UP'}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Actual Stored Statistics Cards */}
      <div>
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-sm font-semibold text-slate-200 tracking-wider uppercase font-mono">
            Platform Statistics (Actual Stored Results)
          </h2>
          <span className="text-xs text-slate-500 font-mono">Real-time DB counts</span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {/* Total Samples */}
          <div className="p-5 rounded-xl bg-[#0c1220] border border-slate-800/80 shadow-lg relative overflow-hidden group hover:border-slate-700 transition-colors">
            <div className="flex items-center justify-between">
              <span className="text-xs font-mono uppercase text-slate-400">Total Samples Analysed</span>
              <div className="w-8 h-8 rounded-lg bg-blue-950/60 border border-blue-800/40 flex items-center justify-center text-blue-400">
                <Binary className="w-4 h-4" />
              </div>
            </div>
            <div className="mt-3 flex items-baseline space-x-2">
              <span className="text-3xl font-bold font-mono text-white">{total}</span>
              <span className="text-xs text-slate-500 font-mono">samples</span>
            </div>
            <span className="text-[11px] text-slate-500 font-mono mt-2 block">
              Persisted in investigations vault
            </span>
          </div>

          {/* Malicious Samples */}
          <div className="p-5 rounded-xl bg-[#0c1220] border border-slate-800/80 shadow-lg relative overflow-hidden group hover:border-slate-700 transition-colors">
            <div className="flex items-center justify-between">
              <span className="text-xs font-mono uppercase text-slate-400">Malicious Detected</span>
              <div className="w-8 h-8 rounded-lg bg-rose-950/60 border border-rose-800/40 flex items-center justify-center text-rose-400">
                <ShieldAlert className="w-4 h-4" />
              </div>
            </div>
            <div className="mt-3 flex items-baseline space-x-2">
              <span className="text-3xl font-bold font-mono text-rose-400">{malicious}</span>
              <span className="text-xs text-rose-500/80 font-mono">critical / high</span>
            </div>
            <span className="text-[11px] text-slate-500 font-mono mt-2 block">
              Triggered threat heuristic signatures
            </span>
          </div>

          {/* Clean / No Detections */}
          <div className="p-5 rounded-xl bg-[#0c1220] border border-slate-800/80 shadow-lg relative overflow-hidden group hover:border-slate-700 transition-colors">
            <div className="flex items-center justify-between">
              <span className="text-xs font-mono uppercase text-slate-400">No Detections / Clean</span>
              <div className="w-8 h-8 rounded-lg bg-emerald-950/60 border border-emerald-800/40 flex items-center justify-center text-emerald-400">
                <ShieldCheck className="w-4 h-4" />
              </div>
            </div>
            <div className="mt-3 flex items-baseline space-x-2">
              <span className="text-3xl font-bold font-mono text-emerald-400">{clean}</span>
              <span className="text-xs text-emerald-500/80 font-mono">samples</span>
            </div>
            <span className="text-[11px] text-slate-500 font-mono mt-2 block">
              Zero signature rule hits observed
            </span>
          </div>

          {/* Pending Investigations */}
          <div className="p-5 rounded-xl bg-[#0c1220] border border-slate-800/80 shadow-lg relative overflow-hidden group hover:border-slate-700 transition-colors">
            <div className="flex items-center justify-between">
              <span className="text-xs font-mono uppercase text-slate-400">Analyses in Progress</span>
              <div className="w-8 h-8 rounded-lg bg-slate-900 border border-slate-800 flex items-center justify-center text-slate-400">
                <Clock className="w-4 h-4" />
              </div>
            </div>
            <div className="mt-3 flex items-baseline space-x-2">
              <span className="text-3xl font-bold font-mono text-slate-300">{active}</span>
              <span className="text-xs text-slate-500 font-mono">queued or running</span>
            </div>
            <span className="text-[11px] text-slate-500 font-mono mt-2 block">
              Jobs of every module
            </span>
          </div>
        </div>
      </div>

      {/* Analysis jobs per module and recent cases */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="p-5 rounded-xl bg-[#0c1220] border border-slate-800/80 space-y-3">
          <h2 className="text-sm font-semibold text-slate-200 tracking-wider uppercase font-mono">Analyses by Module</h2>
          <div className="grid grid-cols-2 gap-2.5">
            {[['static', Binary], ['network', Network], ['disk', HardDrive], ['dynamic', Cpu]].map(([name, Icon]) => (
              <button key={name} type="button" onClick={() => onNavigate(name)}
                className="p-3 rounded-lg bg-slate-900/80 border border-slate-800 hover:border-cyan-800/80 text-left cursor-pointer">
                <div className="flex items-center justify-between text-[11px] font-mono uppercase text-slate-400">
                  <span>{MODULE_LABELS[name]}</span><Icon className="w-3.5 h-3.5" />
                </div>
                <div className="text-xl font-bold font-mono text-white mt-1">{byModule[name] ?? 0}</div>
              </button>
            ))}
          </div>
        </div>
        <div className="p-5 rounded-xl bg-[#0c1220] border border-slate-800/80 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-200 tracking-wider uppercase font-mono">Recent Cases</h2>
            <button type="button" onClick={() => onNavigate('reports')}
              className="text-xs text-cyan-400 hover:text-cyan-300 font-mono flex items-center space-x-1 cursor-pointer">
              <span>Cases & reports</span><ArrowRight className="w-3 h-3" />
            </button>
          </div>
          {cases.loading && <div className="text-xs text-slate-500">Loading...</div>}
          {cases.error && <div className="text-xs text-rose-400">Cases could not be loaded.</div>}
          {cases.data && cases.data.items.length === 0 && <div className="text-xs text-slate-500">No cases yet.</div>}
          <ul className="space-y-1.5">
            {cases.data?.items.map((c) => (
              <li key={c.id} className="flex items-center justify-between text-xs p-2 rounded-lg bg-slate-900/70 border border-slate-800">
                <span className="flex items-center space-x-2 min-w-0">
                  <FileText className="w-3.5 h-3.5 text-slate-500 shrink-0" />
                  <span className="truncate text-slate-200">{c.title}</span>
                </span>
                <span className="text-[10px] font-mono text-slate-500 shrink-0 ml-2">
                  {c.submission_count} file(s) · {formatDate(c.created_at)}
                </span>
              </li>
            ))}
          </ul>
        </div>
      </div>

      {/* Review Quick Test Samples */}
      {bundledSamples && bundledSamples.length > 0 && (
        <div className="p-5 rounded-xl bg-[#0c1220] border border-slate-800/80 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center space-x-2">
              <FileCode className="w-4 h-4 text-cyan-400" />
              <h3 className="text-xs font-bold text-white uppercase tracking-wider font-mono">
                Bundled Test Samples (Quick 1-Click Verification)
              </h3>
            </div>
            <span className="text-[11px] text-slate-500 font-mono">Provided with teammate's static engine</span>
          </div>

          <p className="text-xs text-slate-400">
            For hackathon reviewers: click any sample below to immediately execute the teammate's static analysis engine and view genuine results:
          </p>

          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5 pt-1">
            {bundledSamples.map((sample) => (
              <button
                key={sample.name}
                onClick={() => onRunSample(sample.name)}
                disabled={isLoadingSample}
                className="p-3 rounded-lg bg-slate-900/80 hover:bg-slate-850 border border-slate-800 hover:border-cyan-800/80 text-left transition-all group disabled:opacity-50 cursor-pointer"
              >
                <div className="flex items-center justify-between mb-1.5">
                  <span className="text-[10px] font-mono uppercase text-cyan-400 font-semibold">{sample.extension || 'FILE'}</span>
                  <Play className="w-3 h-3 text-slate-500 group-hover:text-cyan-400 transition-colors" />
                </div>
                <div className="text-xs font-semibold text-slate-200 truncate group-hover:text-white">
                  {sample.name}
                </div>
                <div className="text-[10px] font-mono text-slate-500 mt-1">
                  {formatBytes(sample.size_bytes)}
                </div>
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Recent Investigations Section */}
      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-200 tracking-wider uppercase font-mono">
            Recent Analysis History
          </h2>
          {recent.length > 0 && (
            <button
              onClick={() => onNavigate('history')}
              className="text-xs text-cyan-400 hover:text-cyan-300 font-mono flex items-center space-x-1"
            >
              <span>View full history ({total})</span>
              <ArrowRight className="w-3 h-3" />
            </button>
          )}
        </div>

        {recent.length > 0 ? (
          <div className="rounded-xl border border-slate-800 bg-[#0c1220] overflow-x-auto">
            <table className="w-full min-w-[640px] text-left font-mono text-xs">
              <thead className="bg-slate-900/80 border-b border-slate-800 text-[11px] text-slate-400 uppercase">
                <tr>
                  <th className="py-3 px-4 font-semibold">Sample Name</th>
                  <th className="py-3 px-4 font-semibold">SHA-256 Hash</th>
                  <th className="py-3 px-4 font-semibold">Type</th>
                  <th className="py-3 px-4 font-semibold">Verdict</th>
                  <th className="py-3 px-4 font-semibold text-center">YARA Hits</th>
                  <th className="py-3 px-4 font-semibold">Analyzed Date</th>
                  <th className="py-3 px-4 font-semibold text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-sans">
                {recent.map((inv) => (
                  <tr key={inv.id} className="hover:bg-slate-900/40 transition-colors">
                    <td className="py-3 px-4">
                      <div className="font-semibold text-slate-200 text-xs truncate max-w-xs">
                        {inv.filename}
                      </div>
                      <div className="text-[10px] text-slate-500 font-mono">
                        {formatBytes(inv.file_size)}
                      </div>
                    </td>

                    <td className="py-3 px-4 font-mono text-[11px] text-slate-400">
                      {truncateHash(inv.sha256, 8)}
                    </td>

                    <td className="py-3 px-4">
                      <FileTypeBadge type={inv.file_type} />
                    </td>

                    <td className="py-3 px-4">
                      <VerdictBadge verdict={inv.verdict} size="sm" />
                    </td>

                    <td className="py-3 px-4 text-center font-mono text-xs font-semibold text-slate-300">
                      {inv.yara_match_count ?? 0}
                    </td>

                    <td className="py-3 px-4 text-xs font-mono text-slate-400">
                      {formatDate(inv.created_at)}
                    </td>

                    <td className="py-3 px-4 text-right">
                      <button
                        onClick={() => onSelectInvestigation(inv.id)}
                        className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-cyan-950 hover:text-cyan-300 hover:border-cyan-800 text-xs font-medium text-slate-300 border border-slate-700/80 transition-colors cursor-pointer"
                      >
                        View Report
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          /* First-time Empty State */
          <div className="rounded-xl border border-dashed border-slate-800 bg-[#0c1220]/50 p-10 text-center space-y-4">
            <div className="w-14 h-14 mx-auto rounded-2xl bg-slate-900 border border-slate-800 flex items-center justify-center text-slate-500">
              <FileSearch className="w-7 h-7 text-cyan-500/60" />
            </div>
            <div className="space-y-1">
              <h3 className="text-sm font-semibold text-slate-200">
                No Previous Investigations Recorded
              </h3>
              <p className="text-xs text-slate-400 max-w-md mx-auto leading-relaxed">
                Your investigation database is completely clean. Upload a suspicious executable or document to begin forensic examination.
              </p>
            </div>
            <button
              onClick={() => onNavigate('static')}
              className="inline-flex items-center space-x-2 px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white text-xs font-medium shadow-md transition-all cursor-pointer"
            >
              <Binary className="w-3.5 h-3.5" />
              <span>Submit First Sample for Static Analysis</span>
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
