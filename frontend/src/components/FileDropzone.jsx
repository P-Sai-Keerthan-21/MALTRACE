import React, { useState, useRef } from 'react';
import { UploadCloud, File, AlertCircle, X, ArrowRight, ShieldAlert } from 'lucide-react';
import { formatBytes } from '../utils';

// Supported extensions according to teammate's file_type.py & parsers
const SUPPORTED_EXTENSIONS = [
  '.exe', '.dll', '.sys', '.scr', '.ocx', // PE
  '.elf', '.so', '.bin', '.o', '.ko',     // ELF
  '.pdf',                                 // PDF
  '.apk',                                 // APK
  '.zip', '.jar',                         // ZIP
  '.txt'                                  // IOC / Clean test text
];

const MAX_SIZE_BYTES = 100 * 1024 * 1024; // 100MB

export default function FileDropzone({ onFileSelected, selectedFile, onClear, isAnalyzing, onAnalyze }) {
  const [isDragOver, setIsDragOver] = useState(false);
  const [errorMessage, setErrorMessage] = useState(null);
  const fileInputRef = useRef(null);

  const validateAndSet = (file) => {
    setErrorMessage(null);
    if (!file) return;

    // Check size limit
    if (file.size > MAX_SIZE_BYTES) {
      setErrorMessage(`File size (${formatBytes(file.size)}) exceeds the maximum allowed limit of 100 MB.`);
      return;
    }

    // Check extension
    const extMatch = file.name.match(/\.[^.]+$/);
    const ext = extMatch ? extMatch[0].toLowerCase() : '';
    
    // Note: Teammate's magic bytes detector can also parse files without extension or extension mismatch,
    // but we warn user if it's completely unparseable or unknown format.
    onFileSelected(file);
  };

  const handleDrop = (e) => {
    e.preventDefault();
    setIsDragOver(false);
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      validateAndSet(e.dataTransfer.files[0]);
    }
  };

  const handleDragOver = (e) => {
    e.preventDefault();
    setIsDragOver(true);
  };

  const handleDragLeave = (e) => {
    e.preventDefault();
    setIsDragOver(false);
  };

  const handleInputChange = (e) => {
    if (e.target.files && e.target.files.length > 0) {
      validateAndSet(e.target.files[0]);
    }
  };

  // Quick review test sample generator / loader
  const handleLoadSample = async (sampleName) => {
    try {
      setErrorMessage(null);
      // Fetch sample from backend or static test file
      const response = await fetch(`/api/health`); // quick check
      // We can create a blob representing sample or trigger quick upload
      // Let's create dummy File object with representative bytes or fetch sample
      const res = await fetch(`/samples/${sampleName}`);
      if (res.ok) {
        const blob = await res.blob();
        const file = new window.File([blob], sampleName, { type: 'application/octet-stream' });
        validateAndSet(file);
      } else {
        // Fallback: trigger directly via server
        setErrorMessage(`Could not load bundled sample directly.`);
      }
    } catch (e) {
      setErrorMessage(`Failed to load sample: ${e.message}`);
    }
  };

  return (
    <div className="w-full space-y-4">
      {/* Drag & Drop Area */}
      {!selectedFile ? (
        <div
          onDrop={handleDrop}
          onDragOver={handleDragOver}
          onDragLeave={handleDragLeave}
          onClick={() => fileInputRef.current?.click()}
          className={`relative border-2 border-dashed rounded-xl p-8 sm:p-12 text-center transition-all cursor-pointer ${
            isDragOver
              ? 'border-cyan-400 bg-cyan-950/20 shadow-lg shadow-cyan-950/40'
              : 'border-slate-700/80 bg-slate-900/40 hover:border-slate-600 hover:bg-slate-900/70'
          }`}
        >
          <input
            type="file"
            ref={fileInputRef}
            onChange={handleInputChange}
            className="hidden"
          />

          <div className="w-16 h-16 mx-auto mb-4 rounded-2xl bg-gradient-to-br from-slate-800 to-slate-900 border border-slate-700/80 flex items-center justify-center shadow-inner">
            <UploadCloud className={`w-8 h-8 transition-colors ${isDragOver ? 'text-cyan-400 animate-bounce' : 'text-slate-400'}`} />
          </div>

          <h3 className="text-base font-medium text-slate-200 mb-1">
            Drag & drop a suspicious binary or document here
          </h3>
          <p className="text-xs text-slate-400 mb-4 max-w-md mx-auto">
            Or click to browse from local workstation. The sample is parsed in isolated quarantine and is <strong className="text-slate-300">never executed</strong>.
          </p>

          <div className="flex flex-wrap items-center justify-center gap-1.5 text-[11px] font-mono text-slate-500">
            <span className="text-slate-400">Supported Formats:</span>
            <span className="px-2 py-0.5 rounded bg-slate-800/80 text-cyan-300 border border-slate-700">Windows PE (.exe, .dll)</span>
            <span className="px-2 py-0.5 rounded bg-slate-800/80 text-violet-300 border border-slate-700">Linux ELF (.so, .elf)</span>
            <span className="px-2 py-0.5 rounded bg-slate-800/80 text-rose-300 border border-slate-700">PDF (.pdf)</span>
            <span className="px-2 py-0.5 rounded bg-slate-800/80 text-emerald-300 border border-slate-700">Android APK (.apk)</span>
            <span className="px-2 py-0.5 rounded bg-slate-800/80 text-amber-300 border border-slate-700">ZIP Archives</span>
            <span className="text-slate-500">(Max 100 MB)</span>
          </div>
        </div>
      ) : (
        /* Selected File Card */
        <div className="border border-slate-700/80 bg-slate-900/80 rounded-xl p-5 shadow-lg relative">
          <div className="flex items-start justify-between">
            <div className="flex items-center space-x-4">
              <div className="w-12 h-12 rounded-xl bg-cyan-950/60 border border-cyan-800/60 flex items-center justify-center text-cyan-400 shrink-0">
                <File className="w-6 h-6" />
              </div>
              <div className="min-w-0">
                <div className="flex items-center space-x-2">
                  <h4 className="text-sm font-semibold text-slate-100 truncate max-w-md">
                    {selectedFile.name}
                  </h4>
                  <span className="px-2 py-0.5 rounded text-[10px] font-mono font-medium bg-emerald-500/10 border border-emerald-500/30 text-emerald-400">
                    Ready for Analysis
                  </span>
                </div>
                <div className="flex items-center space-x-3 text-xs text-slate-400 font-mono mt-1">
                  <span>Size: {formatBytes(selectedFile.size)}</span>
                  <span>•</span>
                  <span>Type: {selectedFile.type || 'binary/raw'}</span>
                </div>
              </div>
            </div>

            <div className="flex items-center space-x-2">
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                disabled={isAnalyzing}
                className="text-xs text-slate-400 hover:text-slate-200 px-2.5 py-1.5 rounded-lg border border-slate-800 hover:bg-slate-800 transition-colors disabled:opacity-50"
              >
                Replace
              </button>
              <button
                type="button"
                onClick={onClear}
                disabled={isAnalyzing}
                className="text-slate-400 hover:text-rose-400 p-1.5 rounded-lg border border-slate-800 hover:bg-rose-950/20 transition-colors disabled:opacity-50"
                title="Remove Selected File"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>

          <input
            type="file"
            ref={fileInputRef}
            onChange={handleInputChange}
            className="hidden"
          />

          {/* Action Trigger */}
          <div className="mt-5 pt-4 border-t border-slate-800 flex items-center justify-between">
            <div className="text-[11px] text-slate-400 flex items-center">
              <ShieldAlert className="w-3.5 h-3.5 text-cyan-400 mr-1.5" />
              Safe Inspection: Static disassembly, hashing, string extraction & YARA rule evaluation only.
            </div>

            <button
              onClick={onAnalyze}
              disabled={isAnalyzing}
              className="flex items-center space-x-2 px-5 py-2 rounded-lg bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white text-xs font-semibold shadow-md shadow-cyan-950/60 transition-all disabled:opacity-50 cursor-pointer"
            >
              <span>{isAnalyzing ? 'Analyzing Sample...' : 'Analyse File Now'}</span>
              <ArrowRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      )}

      {/* Error Message */}
      {errorMessage && (
        <div className="flex items-center space-x-2 p-3 rounded-lg bg-rose-950/40 border border-rose-800/60 text-rose-300 text-xs">
          <AlertCircle className="w-4 h-4 shrink-0 text-rose-400" />
          <span>{errorMessage}</span>
        </div>
      )}
    </div>
  );
}
