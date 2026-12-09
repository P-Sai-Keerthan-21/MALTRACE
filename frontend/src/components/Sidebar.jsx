import React from 'react';
import {
  LayoutDashboard,
  Binary,
  Cpu,
  History,
  Globe2,
  Settings,
  ChevronLeft,
  ChevronRight,
  ShieldCheck,
  Network,
  HardDrive,
  FileText
} from 'lucide-react';

export default function Sidebar({ activeTab, setActiveTab, collapsed, setCollapsed, mobileOpen = false, onCloseMobile, health, healthState = 'checking' }) {
  const navItems = [
    { id: 'overview', label: 'Overview', icon: LayoutDashboard },
    { id: 'static', label: 'Static Analysis', icon: Binary },
    { id: 'network', label: 'Network Analysis', icon: Network },
    { id: 'disk', label: 'Disk Forensics', icon: HardDrive },
    { id: 'dynamic', label: 'Dynamic Analysis', icon: Cpu },
    { id: 'history', label: 'Investigation History', icon: History },
    { id: 'threat-intel', label: 'IOC Intelligence', icon: Globe2 },
    { id: 'reports', label: 'Cases & Reports', icon: FileText },
    { id: 'settings', label: 'Settings', icon: Settings },
  ];

  const status = {
    online: { label: 'SERVER ONLINE', dot: 'bg-emerald-400 animate-pulse' },
    offline: { label: 'SERVER UNREACHABLE', dot: 'bg-rose-500' },
    checking: { label: 'CHECKING SERVER', dot: 'bg-slate-500' },
  }[healthState] || { label: 'CHECKING SERVER', dot: 'bg-slate-500' };

  return (
    <>
      {mobileOpen && (
        <div
          className="fixed inset-0 z-20 bg-black/60 backdrop-blur-xs md:hidden"
          onClick={onCloseMobile}
          aria-hidden="true"
        />
      )}
      <aside
        aria-label="Primary Navigation"
        className={`fixed top-0 left-0 bottom-0 z-30 flex flex-col bg-[#0b101b] border-r border-slate-800/80 transition-all duration-300 ${
          collapsed ? 'md:w-20' : 'md:w-64'
        } w-64 ${mobileOpen ? 'translate-x-0' : '-translate-x-full md:translate-x-0'}`}
      >
      {/* Platform Branding */}
      <div className="h-16 px-4 flex items-center justify-between border-b border-slate-800/60 bg-[#0e1422]">
        <div className="flex items-center space-x-3 overflow-hidden">
          <div className="w-9 h-9 rounded-lg bg-gradient-to-tr from-cyan-600 to-blue-500 flex items-center justify-center shadow-lg shadow-cyan-500/20 shrink-0">
            <ShieldCheck className="w-5 h-5 text-white" />
          </div>
          {!collapsed && (
            <div className="flex flex-col min-w-0">
              <span className="text-sm font-bold text-white tracking-wider truncate">
                MALWARE OPS
              </span>
              <span className="text-[10px] text-cyan-400 font-mono tracking-tight uppercase truncate">
                FORENSIC SUITE v1.0
              </span>
            </div>
          )}
        </div>

        <button
          onClick={() => setCollapsed(!collapsed)}
          className="p-1.5 rounded-md text-slate-400 hover:text-white hover:bg-slate-800/60 transition-colors"
          title={collapsed ? "Expand Sidebar" : "Collapse Sidebar"}
        >
          {collapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
        </button>
      </div>

      {/* Navigation Links */}
      <nav className="flex-1 py-4 px-2 space-y-1 overflow-y-auto">
        {navItems.map((item) => {
          const Icon = item.icon;
          const isActive = activeTab === item.id;
          return (
            <button
              key={item.id}
              onClick={() => setActiveTab(item.id)}
              aria-current={isActive ? 'page' : undefined}
              className={`w-full group flex items-center px-3 py-2.5 rounded-lg text-xs font-medium transition-all duration-150 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 ${
                isActive
                  ? 'bg-gradient-to-r from-cyan-950/80 to-blue-950/40 text-cyan-300 border border-cyan-800/60 shadow-sm shadow-cyan-950'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-850/40 border border-transparent'
              }`}
              title={collapsed ? item.label : undefined}
            >
              <Icon
                className={`w-4 h-4 shrink-0 transition-colors ${
                  isActive ? 'text-cyan-400' : 'text-slate-400 group-hover:text-slate-200'
                } ${collapsed ? 'mx-auto' : 'mr-3'}`}
              />
              {!collapsed && (
                <div className="flex-1 flex items-center justify-between text-left truncate">
                  <span className="truncate">{item.label}</span>
                  {item.badge && (
                    <span className={`text-[10px] px-1.5 py-0.5 rounded border uppercase tracking-wider font-mono ${item.badgeColor}`}>
                      {item.badge}
                    </span>
                  )}
                </div>
              )}
            </button>
          );
        })}
      </nav>

      {/* System Status Pill Footer */}
      <div className="p-3 border-t border-slate-800/60 bg-[#090d16]">
        {!collapsed ? (
          <div className="rounded-lg p-2.5 bg-slate-900/80 border border-slate-800/80">
            <div className="flex items-center justify-between mb-1.5">
              <span className="text-[11px] font-semibold text-slate-300 flex items-center">
                <span className={`w-2 h-2 rounded-full mr-2 ${status.dot}`} />
                {status.label}
              </span>
            </div>
            <div className="text-[10px] text-slate-400 space-y-0.5 font-mono">
              <div className="flex justify-between">
                <span>YARA rule files:</span>
                <span className="text-cyan-400">{health?.yara_rules_loaded ?? '-'}</span>
              </div>
              <div className="flex justify-between">
                <span>Engine:</span>
                <span className="text-slate-300">{health?.version ? `v${health.version}` : '-'}</span>
              </div>
            </div>
          </div>
        ) : (
          <div className="flex justify-center" title={status.label}>
            <div className={`w-3 h-3 rounded-full ${status.dot}`} />
          </div>
        )}
      </div>
    </aside>
    </>
  );
}
