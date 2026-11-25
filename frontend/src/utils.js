/**
 * Formatting and utility helpers
 */

export function formatBytes(bytes, decimals = 2) {
  if (!bytes || bytes === 0) return '0 Bytes';
  const k = 1024;
  const dm = decimals < 0 ? 0 : decimals;
  const sizes = ['Bytes', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(dm)) + ' ' + sizes[i];
}

export function formatDate(isoString) {
  if (!isoString) return 'N/A';
  try {
    const d = new Date(isoString);
    if (isNaN(d.getTime())) return isoString;
    return d.toLocaleString('en-US', {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    });
  } catch (e) {
    return isoString;
  }
}

export function truncateHash(hash, chars = 8) {
  if (!hash || hash.length <= chars * 2) return hash || 'N/A';
  return `${hash.slice(0, chars)}...${hash.slice(-chars)}`;
}

export function getExportUrl(id) {
  return `/api/analyses/${id}/export`;
}

export async function copyToClipboard(text) {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    } else {
      const textArea = document.createElement('textarea');
      textArea.value = text;
      textArea.style.position = 'fixed';
      textArea.style.left = '-999999px';
      textArea.style.top = '-999999px';
      document.body.appendChild(textArea);
      textArea.focus();
      textArea.select();
      const successful = document.execCommand('copy');
      textArea.remove();
      return successful;
    }
  } catch (err) {
    console.error('Failed to copy text: ', err);
    return false;
  }
}

export function getVerdictConfig(verdict) {
  switch (verdict) {
    case 'likely_malicious':
      return {
        label: 'Likely Malicious',
        bg: 'bg-rose-950/40',
        border: 'border-rose-600/40',
        text: 'text-rose-400',
        badgeBg: 'bg-rose-500/10',
        badgeBorder: 'border-rose-500/30',
        badgeText: 'text-rose-400',
        iconName: 'AlertTriangle',
        description: 'Critical YARA indicators or high-confidence malicious heuristics detected.',
      };
    case 'suspicious':
      return {
        label: 'Suspicious',
        bg: 'bg-amber-950/40',
        border: 'border-amber-600/40',
        text: 'text-amber-400',
        badgeBg: 'bg-amber-500/10',
        badgeBorder: 'border-amber-500/30',
        badgeText: 'text-amber-400',
        iconName: 'AlertCircle',
        description: 'Anomalies, suspicious API invocations, or medium YARA signatures detected.',
      };
    case 'no_detections':
      return {
        label: 'No YARA Detections',
        bg: 'bg-emerald-950/40',
        border: 'border-emerald-600/40',
        text: 'text-emerald-400',
        badgeBg: 'bg-emerald-500/10',
        badgeBorder: 'border-emerald-500/30',
        badgeText: 'text-emerald-400',
        iconName: 'ShieldCheck',
        description: 'No known rule signatures matched. Static heuristics only.',
      };
    case 'informational':
      return {
        label: 'Informational',
        bg: 'bg-sky-950/40',
        border: 'border-sky-600/40',
        text: 'text-sky-400',
        badgeBg: 'bg-sky-500/10',
        badgeBorder: 'border-sky-500/30',
        badgeText: 'text-sky-400',
        iconName: 'Info',
        description: 'Informational markers observed. No overt threat identified.',
      };
    default:
      return {
        label: verdict ? verdict.replace('_', ' ') : 'Not Assessed',
        bg: 'bg-slate-900/60',
        border: 'border-slate-700/50',
        text: 'text-slate-400',
        badgeBg: 'bg-slate-800/60',
        badgeBorder: 'border-slate-700',
        badgeText: 'text-slate-300',
        iconName: 'HelpCircle',
        description: 'Analysis status pending or incomplete.',
      };
  }
}

export function getSeverityConfig(severity) {
  const s = (severity || '').toLowerCase();
  switch (s) {
    case 'critical':
      return { label: 'CRITICAL', color: 'text-rose-400', bg: 'bg-rose-500/15', border: 'border-rose-500/30' };
    case 'high':
      return { label: 'HIGH', color: 'text-orange-400', bg: 'bg-orange-500/15', border: 'border-orange-500/30' };
    case 'medium':
      return { label: 'MEDIUM', color: 'text-amber-400', bg: 'bg-amber-500/15', border: 'border-amber-500/30' };
    case 'low':
      return { label: 'LOW', color: 'text-blue-400', bg: 'bg-blue-500/15', border: 'border-blue-500/30' };
    case 'info':
      return { label: 'INFO', color: 'text-cyan-400', bg: 'bg-cyan-500/15', border: 'border-cyan-500/30' };
    default:
      return { label: s.toUpperCase() || 'UNKNOWN', color: 'text-slate-400', bg: 'bg-slate-800/40', border: 'border-slate-700' };
  }
}
