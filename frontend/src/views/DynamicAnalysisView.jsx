import React from 'react';
import { 
  Cpu, 
  Workflow, 
  Activity, 
  HardDrive, 
  FileTerminal, 
  Network, 
  ArrowRight,
  Server,
  Lock
} from 'lucide-react';

export default function DynamicAnalysisView() {
  const plannedCapabilities = [
    {
      title: 'CAPE Sandbox Orchestration',
      desc: 'Automated detonation in isolated guest environments with anti-evasion countermeasures and payload extraction.',
      icon: Server,
      badge: 'QEMU / KVM'
    },
    {
      title: 'Process & API Hooking Telemetry',
      desc: 'Real-time monitoring of Native Windows APIs, code injection (process hollowing, reflective DLLs), and thread manipulation.',
      icon: Activity,
      badge: 'Kernel Hook'
    },
    {
      title: 'File System & Registry Tracking',
      desc: 'Intercepts file creation, modification, ransomware encryption patterns, and Run/RunOnce registry persistence keys.',
      icon: HardDrive,
      badge: 'VFS Monitor'
    },
    {
      title: 'Network Traffic & C2 Extraction',
      desc: 'Full PCAP capture, DNS sinkholing, TLS traffic decryption via SSLKEYLOGFILE, and malicious IP/domain correlation.',
      icon: Network,
      badge: 'PCAP / C2'
    },
    {
      title: 'Memory Volatility Analysis',
      desc: 'Full guest RAM snapshots, process memory dumping, in-memory unpacker extraction, and YARA memory scans.',
      icon: Cpu,
      badge: 'Volatility 3'
    },
    {
      title: 'Persistence Mechanism Audit',
      desc: 'Scheduled tasks, WMI event subscriptions, startup folder shortcuts, and service installation detection.',
      icon: Lock,
      badge: 'Persistence'
    }
  ];

  const workflowSteps = [
    {
      step: '01',
      title: 'Sample Submission',
      desc: 'Untrusted binary uploaded with quarantine verification and OS profile selection',
      icon: FileTerminal,
      color: 'from-blue-500 to-cyan-500'
    },
    {
      step: '02',
      title: 'Isolated Sandbox Detonation',
      desc: 'Spun up in clean, snapshot-reverted Windows/Linux QEMU/KVM virtual machine',
      icon: Server,
      color: 'from-cyan-500 to-teal-500'
    },
    {
      step: '03',
      title: 'Behavior Telemetry',
      desc: 'Agent hooks API calls, network packets, file writes, and registry modifications',
      icon: Activity,
      color: 'from-amber-500 to-orange-500'
    },
    {
      step: '04',
      title: 'Dynamic Forensics Synthesis',
      desc: 'Correlates IoCs, generates MITRE ATT&CK mappings, and exports behavioral report',
      icon: Workflow,
      color: 'from-purple-500 to-pink-500'
    }
  ];

  return (
    <div className="space-y-8 max-w-7xl mx-auto">
      {/* Top Banner Notice */}
      <div className="rounded-2xl border border-amber-800/60 bg-gradient-to-br from-[#1c1407]/60 via-[#130f07]/80 to-[#0b101b] p-6 sm:p-8 shadow-xl relative overflow-hidden">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="space-y-2">
            <div className="inline-flex items-center space-x-2 px-3 py-1 rounded-full bg-amber-500/10 border border-amber-500/30 text-amber-400 text-xs font-mono font-medium">
              <span className="w-2 h-2 rounded-full bg-amber-400 animate-pulse mr-1" />
              SCHEDULED FOR MILESTONE 2 • UNDER DEVELOPMENT
            </div>
            <h1 className="text-2xl font-bold text-white tracking-tight">
              Dynamic Sandbox Malware Analysis
            </h1>
            <p className="text-xs sm:text-sm text-slate-300 max-w-2xl leading-relaxed">
              This module provides isolated execution telemetry, process tracing, network intercept, 
              and memory forensics. Designed to seamlessly link with the current Static Analysis engine in the next development review.
            </p>
          </div>

          <div className="p-3 rounded-xl bg-slate-900/80 border border-slate-800 text-xs font-mono text-slate-400 space-y-1 shrink-0">
            <div>Engine Status: <span className="text-amber-400">Roadmap Milestone 2</span></div>
            <div>Isolation Target: <span className="text-slate-300">KVM / QEMU / CAPE</span></div>
            <div>Static Handoff: <span className="text-cyan-400">Architected & Ready</span></div>
          </div>
        </div>
      </div>

      {/* Architectural Workflow Diagram */}
      <div className="p-6 rounded-2xl bg-[#0c1220] border border-slate-800 space-y-6">
        <div>
          <h2 className="text-sm font-semibold text-white tracking-wider uppercase font-mono flex items-center space-x-2">
            <Workflow className="w-4 h-4 text-cyan-400" />
            <span>Dynamic Sandbox Architecture & Execution Lifecycle</span>
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Planned operational workflow connecting Static triage to Isolated Dynamic Detonation:
          </p>
        </div>

        {/* Workflow Diagram Cards */}
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4 relative">
          {workflowSteps.map((step, idx) => {
            const Icon = step.icon;
            return (
              <div 
                key={step.step}
                className="p-5 rounded-xl bg-slate-900/80 border border-slate-800/80 relative flex flex-col justify-between group hover:border-slate-700 transition-colors"
              >
                {/* Step badge */}
                <div className="flex items-center justify-between mb-4">
                  <span className="text-[11px] font-mono font-bold text-cyan-400 px-2 py-0.5 rounded bg-cyan-950/60 border border-cyan-800/40">
                    STEP {step.step}
                  </span>
                  <div className="w-8 h-8 rounded-lg bg-slate-800/80 flex items-center justify-center text-slate-300">
                    <Icon className="w-4 h-4" />
                  </div>
                </div>

                <div className="space-y-2">
                  <h3 className="text-sm font-bold text-white tracking-tight">
                    {step.title}
                  </h3>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    {step.desc}
                  </p>
                </div>

                {/* Arrow indicator (for non-last items) */}
                {idx < workflowSteps.length - 1 && (
                  <div className="hidden md:block absolute -right-3 top-1/2 -translate-y-1/2 z-10 text-slate-600">
                    <ArrowRight className="w-5 h-5 text-slate-500" />
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Planned Capabilities Grid */}
      <div className="space-y-4">
        <h2 className="text-sm font-semibold text-slate-200 tracking-wider uppercase font-mono">
          Planned Dynamic Inspection Modules
        </h2>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {plannedCapabilities.map((cap, i) => {
            const Icon = cap.icon;
            return (
              <div 
                key={i} 
                className="p-5 rounded-xl bg-[#0c1220] border border-slate-800/80 hover:border-slate-700/80 transition-colors space-y-3"
              >
                <div className="flex items-center justify-between">
                  <div className="w-9 h-9 rounded-lg bg-cyan-950/60 border border-cyan-800/40 flex items-center justify-center text-cyan-400">
                    <Icon className="w-4 h-4" />
                  </div>
                  <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-400 border border-slate-700">
                    {cap.badge}
                  </span>
                </div>

                <h3 className="text-sm font-bold text-slate-100">
                  {cap.title}
                </h3>

                <p className="text-xs text-slate-400 leading-relaxed">
                  {cap.desc}
                </p>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
