/** Class names and text formatting shared by the views. */

export function cellText(value) {
  if (value === null || value === undefined || value === '') return '-';
  if (Array.isArray(value)) return value.length ? value.join(', ') : '-';
  if (typeof value === 'boolean') return value ? 'yes' : 'no';
  return String(value);
}

export const buttonPrimary =
  'inline-flex items-center space-x-2 px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white text-xs font-semibold shadow-md shadow-cyan-950/60 transition-all disabled:opacity-50 cursor-pointer disabled:cursor-not-allowed';
export const buttonSecondary =
  'inline-flex items-center space-x-1.5 px-3 py-1.5 rounded-lg border border-slate-700 text-slate-300 hover:text-white hover:bg-slate-800 text-xs transition-colors disabled:opacity-50 cursor-pointer disabled:cursor-not-allowed';
export const inputClass =
  'w-full px-3 py-2 rounded-lg bg-slate-900/80 border border-slate-700 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-600';
