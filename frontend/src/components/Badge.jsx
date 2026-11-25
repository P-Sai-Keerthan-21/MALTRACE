import React from 'react';
import { AlertTriangle, AlertCircle, ShieldCheck, Info, HelpCircle } from 'lucide-react';
import { getVerdictConfig, getSeverityConfig } from '../utils';

export function VerdictBadge({ verdict, size = 'md' }) {
  const config = getVerdictConfig(verdict);
  const sizeClasses = size === 'sm' 
    ? 'text-xs px-2 py-0.5' 
    : size === 'lg' 
      ? 'text-sm px-3.5 py-1.5 font-medium' 
      : 'text-xs px-2.5 py-1 font-medium';

  const icons = {
    AlertTriangle: <AlertTriangle className="w-3.5 h-3.5 mr-1.5 shrink-0" />,
    AlertCircle: <AlertCircle className="w-3.5 h-3.5 mr-1.5 shrink-0" />,
    ShieldCheck: <ShieldCheck className="w-3.5 h-3.5 mr-1.5 shrink-0" />,
    Info: <Info className="w-3.5 h-3.5 mr-1.5 shrink-0" />,
    HelpCircle: <HelpCircle className="w-3.5 h-3.5 mr-1.5 shrink-0" />,
  };

  return (
    <span className={`inline-flex items-center rounded-md border ${config.badgeBg} ${config.badgeBorder} ${config.badgeText} ${sizeClasses}`}>
      {icons[config.iconName]}
      {config.label}
    </span>
  );
}

export function SeverityBadge({ severity }) {
  const config = getSeverityConfig(severity);
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-semibold tracking-wider border ${config.bg} ${config.border} ${config.color}`}>
      {config.label}
    </span>
  );
}

export function FileTypeBadge({ type }) {
  const t = (type || 'unknown').toLowerCase();
  const map = {
    pe: { label: 'PE / EXE', color: 'text-cyan-400 bg-cyan-950/40 border-cyan-800/50' },
    elf: { label: 'ELF / Linux', color: 'text-violet-400 bg-violet-950/40 border-violet-800/50' },
    pdf: { label: 'PDF Document', color: 'text-rose-400 bg-rose-950/40 border-rose-800/50' },
    apk: { label: 'APK Android', color: 'text-emerald-400 bg-emerald-950/40 border-emerald-800/50' },
    zip: { label: 'ZIP Archive', color: 'text-amber-400 bg-amber-950/40 border-amber-800/50' },
    dos_mz: { label: 'DOS / MZ', color: 'text-yellow-400 bg-yellow-950/40 border-yellow-800/50' },
    unknown: { label: 'Generic / Unknown', color: 'text-slate-400 bg-slate-800/40 border-slate-700/50' },
  };

  const style = map[t] || map.unknown;

  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-mono font-medium border ${style.color}`}>
      {style.label}
    </span>
  );
}
