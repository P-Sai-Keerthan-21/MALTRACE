import React, { useRef, useState } from 'react';
import { ArrowRight, File, Loader2, UploadCloud, X } from 'lucide-react';
import { uploadEvidence } from '../api';
import { formatBytes } from '../utils';
import { ErrorState } from './ui';

/**
 * Upload one file as evidence (POST /api/evidence). Based on FileDropzone's look.
 * `kind` forces how the server treats the file; without it the server decides from its content.
 * The size check here only saves a wasted upload: the server enforces the limit.
 */
export default function EvidenceUpload({ kind, caseId, maxBytes, title, hint, formats, onUploaded }) {
  const [file, setFile] = useState(null);
  const [dragOver, setDragOver] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const input = useRef(null);

  const choose = (chosen) => {
    setError(null);
    if (!chosen) return;
    if (chosen.size === 0) {
      setError('The file is empty.');
      return;
    }
    if (maxBytes && chosen.size > maxBytes) {
      setError(`The file (${formatBytes(chosen.size)}) is larger than the ${formatBytes(maxBytes)} this server accepts.`);
      return;
    }
    setFile(chosen);
  };

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      const received = await uploadEvidence(file, { caseId, kind });
      setFile(null);
      onUploaded?.(received);
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-3">
      <input type="file" ref={input} className="hidden" aria-label={title || 'Choose a file'}
        onChange={(e) => { choose(e.target.files?.[0]); e.target.value = ''; }} />
      {!file ? (
        <div
          role="button"
          tabIndex={0}
          onClick={() => input.current?.click()}
          onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && (e.preventDefault(), input.current?.click())}
          onDragOver={(e) => { e.preventDefault(); setDragOver(true); }}
          onDragLeave={(e) => { e.preventDefault(); setDragOver(false); }}
          onDrop={(e) => { e.preventDefault(); setDragOver(false); choose(e.dataTransfer.files?.[0]); }}
          className={`border-2 border-dashed rounded-xl p-6 sm:p-8 text-center transition-all cursor-pointer focus:outline-none focus-visible:border-cyan-500 ${
            dragOver ? 'border-cyan-400 bg-cyan-950/20' : 'border-slate-700/80 bg-slate-900/40 hover:border-slate-600 hover:bg-slate-900/70'
          }`}
        >
          <UploadCloud className={`w-7 h-7 mx-auto mb-2 ${dragOver ? 'text-cyan-400' : 'text-slate-400'}`} />
          <div className="text-sm font-medium text-slate-200">{title || 'Drop a file here or click to choose one'}</div>
          {hint && <p className="text-xs text-slate-400 mt-1 max-w-lg mx-auto">{hint}</p>}
          <div className="flex flex-wrap items-center justify-center gap-1.5 mt-3 text-[11px] font-mono text-slate-500">
            {formats && <span className="px-2 py-0.5 rounded bg-slate-800/80 text-cyan-300 border border-slate-700">{formats}</span>}
            {maxBytes ? <span>(max {formatBytes(maxBytes)})</span> : null}
          </div>
        </div>
      ) : (
        <div className="border border-slate-700/80 bg-slate-900/80 rounded-xl p-4 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center space-x-3 min-w-0">
            <div className="w-10 h-10 rounded-lg bg-cyan-950/60 border border-cyan-800/60 flex items-center justify-center text-cyan-400 shrink-0">
              <File className="w-5 h-5" />
            </div>
            <div className="min-w-0">
              <div className="text-sm font-semibold text-slate-100 truncate max-w-xs sm:max-w-md">{file.name}</div>
              <div className="text-xs text-slate-400 font-mono">{formatBytes(file.size)}</div>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <button type="button" onClick={() => setFile(null)} disabled={busy} title="Remove"
              className="p-1.5 rounded-lg border border-slate-800 text-slate-400 hover:text-rose-400 disabled:opacity-50 cursor-pointer">
              <X className="w-4 h-4" />
            </button>
            <button type="button" onClick={submit} disabled={busy}
              className="flex items-center space-x-2 px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white text-xs font-semibold disabled:opacity-50 cursor-pointer">
              {busy ? <Loader2 className="w-4 h-4 animate-spin" /> : <ArrowRight className="w-4 h-4" />}
              <span>{busy ? 'Uploading...' : 'Upload and analyse'}</span>
            </button>
          </div>
        </div>
      )}
      {error && <ErrorState error={error} />}
    </div>
  );
}
