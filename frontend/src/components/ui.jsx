import React from 'react';
import { AlertCircle, ChevronLeft, ChevronRight, Inbox, Info, Loader2 } from 'lucide-react';
import { cellText } from './styles';

/** Building blocks shared by the views, in the dashboard's existing style. */

export function Panel({ title, icon: Icon, actions, children, className = '' }) {
  return (
    <section className={`p-5 rounded-xl bg-[#0c1220] border border-slate-800/80 space-y-4 ${className}`}>
      {(title || actions) && (
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
          {title && (
            <h2 className="text-sm font-semibold text-white flex items-center space-x-2">
              {Icon && <Icon className="w-4 h-4 text-cyan-400" />}
              <span>{title}</span>
            </h2>
          )}
          {actions && <div className="flex items-center gap-2">{actions}</div>}
        </div>
      )}
      {children}
    </section>
  );
}

export function ViewHeader({ title, description, children }) {
  return (
    <div className="border-b border-slate-800 pb-4 flex flex-col md:flex-row md:items-end md:justify-between gap-3">
      <div>
        <h1 className="text-xl font-bold text-white tracking-tight">{title}</h1>
        {description && <p className="text-xs text-slate-400 mt-1 max-w-3xl leading-relaxed">{description}</p>}
      </div>
      {children}
    </div>
  );
}

export function LoadingState({ label = 'Loading...' }) {
  return (
    <div role="status" className="flex items-center justify-center py-8 text-xs text-slate-400 space-x-2">
      <Loader2 className="w-4 h-4 animate-spin text-cyan-400" />
      <span>{label}</span>
    </div>
  );
}

export function EmptyState({ title = 'Nothing here yet', children }) {
  return (
    <div className="flex flex-col items-center justify-center py-8 text-center space-y-1.5">
      <Inbox className="w-6 h-6 text-slate-600" />
      <div className="text-xs font-semibold text-slate-300">{title}</div>
      {children && <div className="text-xs text-slate-500 max-w-md">{children}</div>}
    </div>
  );
}

export function ErrorState({ error, onRetry }) {
  const message = typeof error === 'string' ? error : error?.message || 'Something went wrong.';
  return (
    <div role="alert" className="flex items-center justify-between gap-3 p-3 rounded-lg bg-rose-950/40 border border-rose-800/60 text-rose-300 text-xs">
      <span className="flex items-center space-x-2">
        <AlertCircle className="w-4 h-4 shrink-0 text-rose-400" />
        <span>{message}</span>
      </span>
      {onRetry && (
        <button type="button" onClick={onRetry}
          className="px-2.5 py-1 rounded border border-rose-800 hover:bg-rose-900/40 text-rose-200 cursor-pointer">
          Try again
        </button>
      )}
    </div>
  );
}

export function Notice({ tone = 'info', children }) {
  const tones = {
    info: 'bg-sky-950/30 border-sky-800/50 text-sky-200',
    warn: 'bg-amber-950/30 border-amber-800/50 text-amber-200',
  };
  return (
    <div className={`flex items-start space-x-2 p-3 rounded-lg border text-xs ${tones[tone]}`}>
      <Info className="w-4 h-4 shrink-0 mt-px" />
      <div className="space-y-1">{children}</div>
    </div>
  );
}

/**
 * A table of rows. `columns` is [{ key, label, render?, className? }].
 * Cells are plain text unless `render` returns elements; nothing is injected as HTML.
 */
export function DataTable({ columns, rows, rowKey, onRowClick, selectedKey, empty = 'No entries.' }) {
  if (!rows || rows.length === 0) return <EmptyState title={empty} />;
  return (
    <div className="overflow-x-auto rounded-lg border border-slate-800">
      <table className="w-full text-xs">
        <thead className="bg-slate-900/80 text-slate-400 font-mono uppercase text-[10px] tracking-wider">
          <tr>
            {columns.map((column) => (
              <th key={column.key} scope="col" className="text-left px-3 py-2 font-medium whitespace-nowrap">
                {column.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-800/80">
          {rows.map((row, index) => {
            const key = rowKey ? rowKey(row, index) : index;
            const clickable = Boolean(onRowClick);
            return (
              <tr
                key={key}
                onClick={clickable ? () => onRowClick(row) : undefined}
                onKeyDown={clickable ? (e) => (e.key === 'Enter' || e.key === ' ') && (e.preventDefault(), onRowClick(row)) : undefined}
                tabIndex={clickable ? 0 : undefined}
                aria-selected={clickable ? key === selectedKey : undefined}
                className={`${clickable ? 'cursor-pointer hover:bg-slate-900/70 focus:outline-none focus-visible:bg-slate-900' : ''} ${key === selectedKey ? 'bg-cyan-950/30' : ''}`}
              >
                {columns.map((column) => (
                  <td key={column.key} className={`px-3 py-2 align-top text-slate-300 ${column.className || ''}`}>
                    {column.render ? column.render(row) : cellText(row[column.key])}
                  </td>
                ))}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export function Pager({ total, limit, offset, onChange }) {
  if (!total || total <= limit) return null;
  const first = offset + 1;
  const last = Math.min(offset + limit, total);
  const button = 'p-1.5 rounded border border-slate-800 text-slate-300 hover:bg-slate-800 disabled:opacity-40 cursor-pointer disabled:cursor-default';
  return (
    <div className="flex items-center justify-end space-x-2 text-[11px] font-mono text-slate-400">
      <span>{first}-{last} of {total}</span>
      <button type="button" className={button} disabled={offset === 0}
        onClick={() => onChange(Math.max(0, offset - limit))} aria-label="Previous page">
        <ChevronLeft className="w-3.5 h-3.5" />
      </button>
      <button type="button" className={button} disabled={last >= total}
        onClick={() => onChange(offset + limit)} aria-label="Next page">
        <ChevronRight className="w-3.5 h-3.5" />
      </button>
    </div>
  );
}

export function Stat({ label, value, tone = 'text-white' }) {
  return (
    <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800">
      <div className="text-[10px] font-mono uppercase text-slate-500">{label}</div>
      <div className={`text-lg font-bold font-mono mt-0.5 ${tone}`}>{value ?? '-'}</div>
    </div>
  );
}
