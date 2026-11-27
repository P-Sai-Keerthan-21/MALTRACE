import React, { useState } from 'react';
import { 
  History, 
  Search, 
  Trash2, 
  Download, 
  Copy, 
  Check, 
  RefreshCw,
  AlertCircle
} from 'lucide-react';
import { VerdictBadge, FileTypeBadge } from '../components/Badge';
import { formatBytes, formatDate, truncateHash, copyToClipboard } from '../utils';
import { downloadExportReport } from '../api';

export default function HistoryView({ 
  investigations, 
  totalCount, 
  searchQuery, 
  setSearchQuery, 
  verdictFilter, 
  setVerdictFilter, 
  typeFilter, 
  setTypeFilter, 
  onRefresh, 
  onSelectInvestigation, 
  onDeleteInvestigation, 
  isLoading,
  user
}) {
  const isAdmin = user?.role === 'admin';
  const [copiedId, setCopiedId] = useState(null);
  const [itemToDelete, setItemToDelete] = useState(null);

  const handleCopy = async (text, id) => {
    const ok = await copyToClipboard(text);
    if (ok) {
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 2000);
    }
  };

  const confirmDelete = () => {
    if (itemToDelete) {
      onDeleteInvestigation(itemToDelete.id);
      setItemToDelete(null);
    }
  };

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      {/* Header and Controls */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <h1 className="text-xl font-bold text-white tracking-tight flex items-center space-x-2">
            <span>Investigation History Vault</span>
            <span className="text-xs font-mono font-normal text-slate-400 bg-slate-800/80 px-2 py-0.5 rounded border border-slate-700">
              {totalCount} Total Persisted Records
            </span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Forensic analysis records stored persistently in local SQLite database. Accessible across server sessions.
          </p>
        </div>

        <button
          onClick={onRefresh}
          disabled={isLoading}
          className="flex items-center space-x-2 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-medium border border-slate-700 transition-colors self-start md:self-auto cursor-pointer"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      {/* Filter and Search Bar */}
      <div className="p-4 rounded-xl bg-[#0c1220] border border-slate-800/80 flex flex-col md:flex-row items-center justify-between gap-3">
        {/* Search */}
        <div className="relative w-full md:w-96">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search by sample name, SHA-256 or ID..."
            className="w-full pl-9 pr-4 py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 font-mono"
          />
        </div>

        {/* Filters */}
        <div className="flex items-center space-x-3 w-full md:w-auto">
          <div className="flex items-center space-x-2">
            <span className="text-xs text-slate-400 font-mono">Verdict:</span>
            <select
              value={verdictFilter}
              onChange={(e) => setVerdictFilter(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-300 focus:outline-none font-mono"
            >
              <option value="">All Verdicts</option>
              <option value="likely_malicious">Likely Malicious</option>
              <option value="suspicious">Suspicious</option>
              <option value="no_detections">No Detections</option>
              <option value="informational">Informational</option>
            </select>
          </div>

          <div className="flex items-center space-x-2">
            <span className="text-xs text-slate-400 font-mono">Type:</span>
            <select
              value={typeFilter}
              onChange={(e) => setTypeFilter(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-300 focus:outline-none font-mono"
            >
              <option value="">All Types</option>
              <option value="pe">PE / Executables</option>
              <option value="elf">ELF / Linux</option>
              <option value="pdf">PDF Documents</option>
              <option value="apk">APK Android</option>
              <option value="zip">ZIP Archives</option>
            </select>
          </div>
        </div>
      </div>

      {/* Investigations Table */}
      {investigations.length > 0 ? (
        <div className="rounded-xl border border-slate-800 bg-[#0c1220] overflow-hidden shadow-xl">
          <table className="w-full text-left font-mono text-xs">
            <thead className="bg-slate-900/90 border-b border-slate-800 text-[11px] text-slate-400 uppercase tracking-wider">
              <tr>
                <th className="py-3 px-4 font-semibold">Sample Name & ID</th>
                <th className="py-3 px-4 font-semibold">SHA-256 Hash</th>
                <th className="py-3 px-4 font-semibold">Format</th>
                <th className="py-3 px-4 font-semibold">Verdict</th>
                <th className="py-3 px-4 font-semibold text-center">YARA</th>
                <th className="py-3 px-4 font-semibold text-center">IOCs</th>
                <th className="py-3 px-4 font-semibold">Analysis Date</th>
                <th className="py-3 px-4 font-semibold text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-sans">
              {investigations.map((item) => (
                <tr key={item.id} className="hover:bg-slate-900/40 transition-colors">
                  {/* Name and ID */}
                  <td className="py-3 px-4">
                    <div className="font-semibold text-slate-200 text-xs truncate max-w-xs">
                      {item.filename}
                    </div>
                    <div className="flex items-center space-x-2 text-[10px] text-slate-500 font-mono mt-0.5">
                      <span>ID: {item.id.slice(0, 8)}</span>
                      <span>•</span>
                      <span>{formatBytes(item.file_size)}</span>
                    </div>
                  </td>

                  {/* Hash with copy */}
                  <td className="py-3 px-4 font-mono text-[11px] text-slate-300">
                    <div className="flex items-center space-x-1.5">
                      <span>{truncateHash(item.sha256, 8)}</span>
                      <button
                        onClick={() => handleCopy(item.sha256, item.id)}
                        className="text-slate-500 hover:text-slate-300 p-0.5 rounded"
                        title="Copy full SHA-256"
                      >
                        {copiedId === item.id ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                      </button>
                    </div>
                  </td>

                  {/* File Type */}
                  <td className="py-3 px-4">
                    <FileTypeBadge type={item.file_type} />
                  </td>

                  {/* Verdict */}
                  <td className="py-3 px-4">
                    <VerdictBadge verdict={item.verdict} size="sm" />
                  </td>

                  {/* YARA Hits */}
                  <td className="py-3 px-4 text-center font-mono text-xs font-semibold text-slate-300">
                    {item.yara_match_count ?? 0}
                  </td>

                  {/* IOCs count */}
                  <td className="py-3 px-4 text-center font-mono text-xs text-cyan-400 font-medium">
                    {item.iocs_count ?? 0}
                  </td>

                  {/* Date */}
                  <td className="py-3 px-4 text-xs font-mono text-slate-400">
                    {formatDate(item.created_at)}
                  </td>

                  {/* Actions */}
                  <td className="py-3 px-4 text-right">
                    <div className="flex items-center justify-end space-x-2">
                      <button
                        onClick={() => onSelectInvestigation(item.id)}
                        className="px-2.5 py-1 rounded bg-slate-800 hover:bg-cyan-950 hover:text-cyan-300 hover:border-cyan-800 text-xs font-medium text-slate-300 border border-slate-700 transition-colors cursor-pointer"
                      >
                        View Report
                      </button>

                      <button
                        type="button"
                        onClick={() => downloadExportReport(item.id, item.filename)}
                        className="p-1 rounded text-slate-400 hover:text-slate-200 hover:bg-slate-800 cursor-pointer"
                        title="Download JSON Report"
                        aria-label={`Download JSON report for ${item.filename}`}
                      >
                        <Download className="w-3.5 h-3.5" />
                      </button>

                      <button
                        type="button"
                        onClick={() => isAdmin && setItemToDelete(item)}
                        disabled={!isAdmin}
                        className={`p-1 rounded ${
                          isAdmin
                            ? 'text-slate-500 hover:text-rose-400 hover:bg-rose-950/20 cursor-pointer'
                            : 'text-slate-700 cursor-not-allowed opacity-50'
                        }`}
                        title={isAdmin ? 'Delete Record' : 'Administrator role required to delete records'}
                        aria-label={`Delete ${item.filename}`}
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        /* Empty State */
        <div className="rounded-xl border border-dashed border-slate-800 bg-[#0c1220]/40 p-12 text-center space-y-3">
          <History className="w-8 h-8 text-slate-600 mx-auto" />
          <h3 className="text-sm font-semibold text-slate-300">No Investigations Found</h3>
          <p className="text-xs text-slate-500 max-w-sm mx-auto">
            {searchQuery || verdictFilter || typeFilter 
              ? 'No investigations match your active search and filter criteria.'
              : 'No static malware analyses have been recorded in the database yet.'}
          </p>
        </div>
      )}

      {/* Confirmation Modal */}
      {itemToDelete && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-xs p-4">
          <div className="bg-[#0e1422] border border-slate-700 rounded-xl max-w-md w-full p-6 shadow-2xl space-y-4">
            <div className="flex items-center space-x-3 text-rose-400">
              <div className="p-2 rounded-lg bg-rose-950/60 border border-rose-800/40">
                <AlertCircle className="w-6 h-6" />
              </div>
              <div>
                <h3 className="text-sm font-bold text-white">Confirm Record Deletion</h3>
                <span className="text-xs text-slate-400">This action cannot be undone.</span>
              </div>
            </div>

            <p className="text-xs text-slate-300 leading-relaxed">
              Are you sure you want to permanently delete the investigation record for sample <strong className="text-white font-mono">{itemToDelete.filename}</strong> (ID: {itemToDelete.id.slice(0, 8)})?
            </p>

            <div className="flex items-center justify-end space-x-3 pt-2">
              <button
                onClick={() => setItemToDelete(null)}
                className="px-4 py-2 rounded-lg border border-slate-700 text-xs font-medium text-slate-300 hover:bg-slate-800 transition-colors"
              >
                Cancel
              </button>
              <button
                onClick={confirmDelete}
                className="px-4 py-2 rounded-lg bg-rose-600 hover:bg-rose-500 text-xs font-semibold text-white shadow-md transition-colors"
              >
                Delete Investigation
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
