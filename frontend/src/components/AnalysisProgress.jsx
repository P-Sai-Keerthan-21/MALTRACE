import React, { useState, useEffect } from 'react';
import { Loader2, CheckCircle2, Circle } from 'lucide-react';

const STAGES = [
  { id: 'quarantine', label: 'Quarantine & Input Validation', desc: 'Isolating untrusted sample in non-executable sandbox' },
  { id: 'hashes', label: 'Cryptographic Hashing', desc: 'Computing SHA-256, SHA-1, MD5 across streaming chunks' },
  { id: 'type_entropy', label: 'Magic Bytes & Shannon Entropy', desc: 'Verifying headers and detecting packing/encryption levels' },
  { id: 'metadata', label: 'Format-Specific Parsing', desc: 'Extracting PE/ELF sections, symbols, imports, and anomalies' },
  { id: 'strings', label: 'String & IOC Discovery', desc: 'Scanning printable strings, network endpoints, paths and APIs' },
  { id: 'yara', label: 'YARA Heuristic Signature Engine', desc: 'Evaluating 23 compiled rules across process memory & files' },
];

export default function AnalysisProgress({ fileName }) {
  const [currentStageIndex, setCurrentStageIndex] = useState(0);

  useEffect(() => {
    const timer = setInterval(() => {
      setCurrentStageIndex((prev) => {
        if (prev < STAGES.length - 1) return prev + 1;
        return prev;
      });
    }, 280);

    return () => clearInterval(timer);
  }, []);

  return (
    <div className="border border-cyan-800/40 bg-[#0c1220] rounded-xl p-6 shadow-2xl relative overflow-hidden">
      {/* Background glowing line */}
      <div className="absolute top-0 left-0 right-0 h-1 bg-gradient-to-r from-cyan-500 via-blue-500 to-indigo-500 animate-pulse" />

      <div className="flex items-center justify-between mb-6 pb-4 border-b border-slate-800/80">
        <div className="flex items-center space-x-3">
          <div className="w-10 h-10 rounded-xl bg-cyan-950/80 border border-cyan-800/60 flex items-center justify-center text-cyan-400">
            <Loader2 className="w-5 h-5 animate-spin" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-slate-100 flex items-center space-x-2">
              <span>Static Malware Analysis in Progress</span>
              <span className="text-[10px] px-2 py-0.5 rounded-full bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 font-mono">
                Running
              </span>
            </h3>
            <p className="text-xs text-slate-400 font-mono truncate max-w-md">
              Target: <span className="text-slate-300">{fileName}</span>
            </p>
          </div>
        </div>

        <div className="text-right">
          <div className="text-xs font-mono text-cyan-400 font-medium">
            Stage {currentStageIndex + 1} of {STAGES.length}
          </div>
          <div className="text-[11px] text-slate-500">Non-executable execution</div>
        </div>
      </div>

      {/* Stage Items */}
      <div className="space-y-3">
        {STAGES.map((stage, idx) => {
          const isDone = idx < currentStageIndex;
          const isCurrent = idx === currentStageIndex;
          const isPending = idx > currentStageIndex;

          return (
            <div
              key={stage.id}
              className={`flex items-start space-x-3 p-2.5 rounded-lg border transition-all ${
                isCurrent
                  ? 'bg-cyan-950/30 border-cyan-700/50 text-cyan-300'
                  : isDone
                  ? 'bg-slate-900/40 border-slate-800/60 text-slate-400'
                  : 'bg-transparent border-transparent text-slate-600'
              }`}
            >
              <div className="mt-0.5 shrink-0">
                {isDone ? (
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                ) : isCurrent ? (
                  <Loader2 className="w-4 h-4 text-cyan-400 animate-spin" />
                ) : (
                  <Circle className="w-4 h-4 text-slate-700" />
                )}
              </div>
              <div className="flex-1 min-w-0">
                <div className="flex items-center justify-between">
                  <span className={`text-xs font-medium ${isCurrent ? 'text-cyan-200' : isDone ? 'text-slate-300' : 'text-slate-500'}`}>
                    {stage.label}
                  </span>
                  {isDone && <span className="text-[10px] text-emerald-400 font-mono">OK</span>}
                </div>
                <p className="text-[11px] text-slate-500 truncate mt-0.5">{stage.desc}</p>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
