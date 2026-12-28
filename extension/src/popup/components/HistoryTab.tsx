import { Clock, Trash2 } from 'lucide-react';
import type { TranslationDict } from '../../i18n/tr';
import type { LocalHistoryEntry } from '../../types';

interface Props {
  items: LocalHistoryEntry[];
  dict: TranslationDict;
  onClear: () => void;
}

export function HistoryTab({ items, dict, onClear }: Props) {
  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <h2 className="text-xs font-semibold uppercase tracking-wide qs-muted flex items-center gap-1.5">
          <Clock className="w-3.5 h-3.5" />
          {dict.history.title} ({items.length})
        </h2>
        {items.length > 0 && (
          <button
            type="button"
            onClick={onClear}
            className="text-[11px] text-rose-400 hover:text-rose-300 inline-flex items-center gap-1 cursor-pointer"
          >
            <Trash2 className="w-3 h-3" />
            {dict.history.clearLocal}
          </button>
        )}
      </div>

      {items.length === 0 ? (
        <div className="qs-card rounded-xl p-6 text-center text-xs qs-muted">
          {dict.history.empty}
        </div>
      ) : (
        <div className="space-y-2">
          {items.map((item) => (
            <div key={item.id} className="qs-card rounded-xl p-2.5 flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="flex items-center gap-1.5">
                  <span className="text-xs font-semibold truncate">{item.domain}</span>
                  <span
                    className={`text-[9px] px-1.5 py-0.5 rounded border ${
                      item.authorizedSubmission
                        ? 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30'
                        : 'bg-slate-500/15 text-slate-400 border-slate-500/30'
                    }`}
                  >
                    {item.authorizedSubmission
                      ? dict.history.authorizedBadge
                      : dict.history.localBadge}
                  </span>
                </div>
                <div className="text-[10px] qs-muted mt-0.5">
                  {item.tlsVersion ?? 'TLS ?'} · {item.keyExchangeGroup ?? 'KEX ?'} ·{' '}
                  {new Date(item.scannedAt).toLocaleString()}
                </div>
              </div>
              <div className="text-right shrink-0">
                <div
                  className={`text-sm font-bold ${
                    item.readinessScore >= 80
                      ? 'text-emerald-400'
                      : item.readinessScore >= 55
                        ? 'text-amber-400'
                        : 'text-rose-400'
                  }`}
                >
                  {item.readinessScore}/100
                </div>
                <div className="text-[10px] qs-muted">
                  PQC: {dict.pqcStatus[item.pqcKeyEstablishment]}
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
