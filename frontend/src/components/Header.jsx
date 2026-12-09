import React from 'react';
import { Plus, RefreshCw, LogOut, Shield, Menu } from 'lucide-react';

export default function Header({ activeTab, onNewAnalysis, onRefresh, user, onLogout, onOpenMobileMenu }) {
  const titles = {
    overview: 'Investigation Overview',
    static: 'Static Malware Analysis',
    network: 'Network Capture Analysis',
    disk: 'Disk Image Forensics',
    dynamic: 'Dynamic Sandbox Analysis',
    history: 'Investigation History',
    'threat-intel': 'Indicator Intelligence',
    reports: 'Cases & Reports',
    settings: 'Engine & Platform Settings',
  };

  const breadcrumbs = {
    overview: ['SOC Operations', 'Dashboard'],
    static: ['Triage & Forensics', 'Static Disassembly'],
    network: ['Triage & Forensics', 'Packet Captures'],
    disk: ['Triage & Forensics', 'Disk Images'],
    dynamic: ['Behavioral Telemetry', 'Isolated Sandbox'],
    history: ['Evidence Vault', 'Forensic Records'],
    'threat-intel': ['Threat Intelligence', 'Indicators'],
    reports: ['Investigations', 'Cases & Reports'],
    settings: ['Platform', 'Configuration'],
  };

  const currentCrumbs = breadcrumbs[activeTab] || ['Platform', 'View'];

  return (
    <header className="h-16 px-4 sm:px-6 border-b border-slate-800/80 bg-[#0b101b]/90 backdrop-blur-md sticky top-0 z-20 flex items-center justify-between gap-2">
      {/* Title & Breadcrumbs */}
      <div className="flex items-center space-x-3 min-w-0">
        {onOpenMobileMenu && (
          <button
            type="button"
            onClick={onOpenMobileMenu}
            className="p-2 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800/60 border border-slate-800 md:hidden cursor-pointer"
            aria-label="Open navigation menu"
          >
            <Menu className="w-4 h-4" />
          </button>
        )}
        <div className="min-w-0">
          <div className="hidden sm:flex items-center space-x-2 text-[11px] font-mono text-slate-500 uppercase tracking-wider">
            <span>{currentCrumbs[0]}</span>
            <span>/</span>
            <span className="text-cyan-400 font-medium">{currentCrumbs[1]}</span>
          </div>
          <h1 className="text-sm sm:text-base font-semibold text-slate-100 tracking-tight truncate">
            {titles[activeTab] || 'Investigation'}
          </h1>
        </div>
      </div>

      {/* Action Buttons */}
      <div className="flex items-center space-x-3">
        {onRefresh && (
          <button
            onClick={onRefresh}
            className="p-2 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800/60 border border-slate-800 transition-colors"
            title="Refresh Data"
          >
            <RefreshCw className="w-4 h-4" />
          </button>
        )}

        <button
          onClick={onNewAnalysis}
          className="flex items-center space-x-2 px-3.5 py-1.5 rounded-lg bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white text-xs font-medium shadow-md shadow-cyan-950 transition-all cursor-pointer"
        >
          <Plus className="w-4 h-4" />
          <span>New Analysis</span>
        </button>

        <div className="h-5 w-[1px] bg-slate-800 mx-1" />

        <div className="flex items-center space-x-2 px-2.5 py-1 rounded-md bg-slate-900 border border-slate-800 text-[11px] font-mono text-slate-400">
          <span className="w-1.5 h-1.5 rounded-full bg-emerald-400"></span>
          <span>SOC LIVE</span>
        </div>

        {user && (
          <div className="flex items-center space-x-2 pl-2 border-l border-slate-800">
            <div className="flex items-center space-x-1.5 px-2.5 py-1 rounded-md bg-slate-900/90 border border-slate-800 text-[11px] font-mono text-slate-300">
              <Shield className="w-3 h-3 text-cyan-400" />
              <span>{user.username}</span>
              <span className="text-[10px] uppercase text-cyan-400">({user.role})</span>
            </div>
            {onLogout && (
              <button
                onClick={onLogout}
                className="p-2 rounded-lg text-slate-400 hover:text-rose-400 hover:bg-slate-800/60 border border-slate-800 transition-colors cursor-pointer"
                title="Sign Out"
              >
                <LogOut className="w-4 h-4" />
              </button>
            )}
          </div>
        )}
      </div>
    </header>
  );
}
