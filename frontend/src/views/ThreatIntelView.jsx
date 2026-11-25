import React from 'react';
import { 
  Share2, 
  Code2, 
  Layers, 
  Fingerprint, 
  Network,
  Radio
} from 'lucide-react';

export default function ThreatIntelView() {
  const plannedModules = [
    {
      title: 'STIX 2.1 Standardized Bundle Exporter',
      desc: 'Transforms extracted file hashes, suspicious IPs, command-and-control domains, and registry keys into OASIS STIX 2.1 Indicator and Malware cyber observable objects.',
      tag: 'STIX 2.1 JSON',
      icon: Code2
    },
    {
      title: 'TAXII 2.1 Automated Intelligence Sharing',
      desc: 'Seamless ingestion and dissemination channel allowing law enforcement and SOC analysts to query and publish threat collections via trusted TAXII servers.',
      tag: 'TAXII Server',
      icon: Share2
    },
    {
      title: 'MITRE ATT&CK Enterprise Matrix Alignment',
      desc: 'Correlates observed static APIs (process hollowing, reflective loader) and dynamic behaviors directly to MITRE Tactics, Techniques & Procedures (TTPs).',
      tag: 'MITRE TTP',
      icon: Layers
    },
    {
      title: 'Automated IoC Extraction & Deduplication',
      desc: 'Extracts IPv4/IPv6, CIDR blocks, fully-qualified domain names (FQDNs), email addresses, and cryptographic hashes with normalization and reputation scoring.',
      tag: 'IoC Engine',
      icon: Network
    },
    {
      title: 'C2 Infrastructure Fingerprinting',
      desc: 'Extracts hardcoded beaconing endpoints, TLS certificate hashes (JA3/JA4), and user-agent signatures utilized by adversary C2 frameworks (Cobalt Strike, Sliver, Metasploit).',
      tag: 'C2 Profile',
      icon: Radio
    },
    {
      title: 'Malware Family & Cluster Correlation',
      desc: 'Matches samples against known threat actor campaign clusters using Imphash, section hashes, and shared code signatures.',
      tag: 'Campaign Cluster',
      icon: Fingerprint
    }
  ];

  const sampleStixPreview = {
    "type": "bundle",
    "id": "bundle--37d2f451-93c2-4a4a-92fa-06456f9f30b9",
    "spec_version": "2.1",
    "objects": [
      {
        "type": "indicator",
        "spec_version": "2.1",
        "id": "indicator--8e2e2d2b-17d4-4cbf-938f-98ee46b3cd3f",
        "created": "2026-11-17T16:00:00.000Z",
        "name": "Malicious PE Process Injection Hash",
        "pattern": "[file:hashes.'SHA-256' = '901404a30ffbc3cc77c66d820a34577a160d6d109b863fdfbf89842ab58e3427']",
        "pattern_type": "stix",
        "valid_from": "2026-11-17T16:00:00Z"
      }
    ]
  };

  return (
    <div className="space-y-8 max-w-7xl mx-auto">
      {/* Banner */}
      <div className="rounded-2xl border border-sky-800/60 bg-gradient-to-br from-[#061826]/70 via-[#07131e]/80 to-[#0b101b] p-6 sm:p-8 shadow-xl relative overflow-hidden">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="space-y-2">
            <div className="inline-flex items-center space-x-2 px-3 py-1 rounded-full bg-sky-500/10 border border-sky-500/30 text-sky-400 text-xs font-mono font-medium">
              <span className="w-2 h-2 rounded-full bg-sky-400 animate-pulse mr-1" />
              SCHEDULED FOR MILESTONE 3 • UNDER DEVELOPMENT
            </div>
            <h1 className="text-2xl font-bold text-white tracking-tight">
              Threat Intelligence & STIX/TAXII Ingestion
            </h1>
            <p className="text-xs sm:text-sm text-slate-300 max-w-2xl leading-relaxed">
              Standardized cyber threat intelligence exchange, automated IoC synthesis, and TAXII protocol feeds. 
              Designed to connect your team's Static and Dynamic forensic findings directly to national incident response ecosystems.
            </p>
          </div>

          <div className="p-3 rounded-xl bg-slate-900/80 border border-slate-800 text-xs font-mono text-slate-400 space-y-1 shrink-0">
            <div>Standard: <span className="text-sky-400">OASIS STIX 2.1 / TAXII 2.1</span></div>
            <div>Attribution: <span className="text-slate-300">Evidence-Based Correlation</span></div>
            <div>Phase: <span className="text-amber-400">Milestone 3 Roadmap</span></div>
          </div>
        </div>
      </div>

      {/* Planned Modules */}
      <div className="space-y-4">
        <h2 className="text-sm font-semibold text-slate-200 tracking-wider uppercase font-mono">
          Planned Threat Intelligence Features
        </h2>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {plannedModules.map((item, i) => {
            const Icon = item.icon;
            return (
              <div 
                key={i} 
                className="p-5 rounded-xl bg-[#0c1220] border border-slate-800/80 hover:border-slate-700/80 transition-colors space-y-3"
              >
                <div className="flex items-center justify-between">
                  <div className="w-9 h-9 rounded-lg bg-sky-950/60 border border-sky-800/40 flex items-center justify-center text-sky-400">
                    <Icon className="w-4 h-4" />
                  </div>
                  <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-400 border border-slate-700">
                    {item.tag}
                  </span>
                </div>

                <h3 className="text-sm font-bold text-slate-100">
                  {item.title}
                </h3>

                <p className="text-xs text-slate-400 leading-relaxed">
                  {item.desc}
                </p>
              </div>
            );
          })}
        </div>
      </div>

      {/* STIX 2.1 Data Architecture Preview */}
      <div className="p-6 rounded-2xl bg-[#0c1220] border border-slate-800 space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-white tracking-wider uppercase font-mono flex items-center space-x-2">
              <Code2 className="w-4 h-4 text-cyan-400" />
              <span>Target STIX 2.1 Schema Architecture Preview</span>
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              Sample STIX Indicator object that will be synthesized automatically from analysis outputs:
            </p>
          </div>
          <span className="text-[10px] font-mono text-cyan-400 px-2 py-0.5 rounded bg-cyan-950/40 border border-cyan-800/40">
            SPEC v2.1
          </span>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#080c14] p-4 font-mono text-xs text-slate-300 overflow-x-auto">
          <pre>{JSON.stringify(sampleStixPreview, null, 2)}</pre>
        </div>
      </div>
    </div>
  );
}
