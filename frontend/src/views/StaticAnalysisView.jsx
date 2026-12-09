import React, { useState } from 'react';
import { 
  AlertCircle, 
  Play, 
  RotateCcw,
  FileCode
} from 'lucide-react';
import FileDropzone from '../components/FileDropzone';
import AnalysisProgress from '../components/AnalysisProgress';
import AnalysisReport from '../components/AnalysisReport';
import { uploadAndAnalyze } from '../api';
import { formatBytes } from '../utils';

export default function StaticAnalysisView({ 
  currentReport, 
  setCurrentReport, 
  bundledSamples, 
  onRunBundledSample, 
  isAnalyzing, 
  setIsAnalyzing,
  onAnalysisSuccess
}) {
  const [selectedFile, setSelectedFile] = useState(null);
  const [error, setError] = useState(null);

  const handleFileSelected = (file) => {
    setSelectedFile(file);
    setError(null);
  };

  const handleClear = () => {
    setSelectedFile(null);
    setError(null);
  };

  const handleAnalyze = async () => {
    if (!selectedFile) return;

    setIsAnalyzing(true);
    setError(null);

    try {
      const report = await uploadAndAnalyze(selectedFile);
      setCurrentReport(report);
      if (onAnalysisSuccess) {
        onAnalysisSuccess(report);
      }
    } catch (err) {
      setError(err.message || 'Static analysis engine encountered an unexpected error.');
    } finally {
      setIsAnalyzing(false);
    }
  };

  const handleNewAnalysis = () => {
    setCurrentReport(null);
    setSelectedFile(null);
    setError(null);
  };

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      {/* Header Info */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <div className="flex items-center space-x-2">
            <h1 className="text-xl font-bold text-white tracking-tight">
              Static Malware Disassembly & Forensics
            </h1>
            <span className="px-2 py-0.5 rounded text-[10px] font-mono font-medium bg-cyan-500/10 border border-cyan-500/30 text-cyan-400">
              Active Module
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1 max-w-2xl">
            Examines executable binaries, byte patterns, hashes, and embedded structural metadata 
            without running code. Powered by your team's native Python static analysis engine.
          </p>
        </div>

        {currentReport && (
          <button
            onClick={handleNewAnalysis}
            className="flex items-center space-x-2 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700 transition-colors shrink-0"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Analyse Another File</span>
          </button>
        )}
      </div>

      {/* Error Alert */}
      {error && (
        <div className="p-4 rounded-xl bg-rose-950/40 border border-rose-800/60 text-rose-300 text-xs flex items-start space-x-3">
          <AlertCircle className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <h4 className="font-semibold text-rose-200">Analysis Execution Error</h4>
            <p className="leading-relaxed">{error}</p>
          </div>
        </div>
      )}

      {/* Upload & Progress Area (shown when not viewing report) */}
      {!currentReport && (
        <div className="space-y-6">
          {isAnalyzing ? (
            <AnalysisProgress fileName={selectedFile?.name || 'Uploaded Sample'} />
          ) : (
            <>
              {/* Main File Dropzone */}
              <FileDropzone
                onFileSelected={handleFileSelected}
                selectedFile={selectedFile}
                onClear={handleClear}
                isAnalyzing={isAnalyzing}
                onAnalyze={handleAnalyze}
              />

              {/* Bundled Samples Section */}
              {bundledSamples && bundledSamples.length > 0 && !selectedFile && (
                <div className="p-5 rounded-xl bg-[#0c1220] border border-slate-800/80 space-y-3">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center space-x-2">
                      <FileCode className="w-4 h-4 text-cyan-400" />
                      <h3 className="text-xs font-bold text-white uppercase tracking-wider font-mono">
                        Quick Evaluation Samples
                      </h3>
                    </div>
                    <span className="text-[11px] text-slate-500 font-mono">Real files bundled in engine/samples</span>
                  </div>

                  <p className="text-xs text-slate-400">
                    Need a test file immediately? Click any real sample below to test the static analysis pipeline:
                  </p>

                  <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5">
                    {bundledSamples.map((sample) => (
                      <button
                        key={sample.name}
                        onClick={() => onRunBundledSample(sample.name)}
                        className="p-3 rounded-lg bg-slate-900/80 hover:bg-slate-850 border border-slate-800 hover:border-cyan-800 text-left transition-all group cursor-pointer"
                      >
                        <div className="flex items-center justify-between mb-1">
                          <span className="text-[10px] font-mono text-cyan-400 font-semibold uppercase">{sample.extension || 'BIN'}</span>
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
            </>
          )}
        </div>
      )}

      {/* Complete Structured Analysis Report */}
      {currentReport && (
        <AnalysisReport 
          key={currentReport.analysis_id || 'report'}
          report={currentReport} 
          onNewAnalysis={handleNewAnalysis} 
        />
      )}
    </div>
  );
}
