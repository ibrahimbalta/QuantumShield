import type { TranslationDict } from '../../i18n/tr';
import type { FindingItem, Severity } from '../../types';
import { ProvenanceBadge } from './ProvenanceBadge';

interface Props {
  findings: FindingItem[];
  dict: TranslationDict;
}

const SEV_BADGE: Record<Severity, string> = {
  critical: 'bg-rose-500/20 text-rose-400 border-rose-500/40',
  high: 'bg-orange-500/20 text-orange-400 border-orange-500/40',
  medium: 'bg-amber-500/20 text-amber-400 border-amber-500/40',
  low: 'bg-sky-500/20 text-sky-400 border-sky-500/40',
  info: 'bg-slate-500/20 text-slate-300 border-slate-500/40',
  unknown: 'bg-slate-500/20 text-slate-400 border-slate-500/40',
};

export function FindingsList({ findings, dict }: Props) {
  if (findings.length === 0) return null;

  return (
    <div className="space-y-2">
      <h3 className="text-xs font-semibold uppercase tracking-wide qs-muted">
        {dict.inspect.findingsTitle}
      </h3>
      {findings.map((f) => (
        <div key={f.id} className="qs-card rounded-xl p-2.5 space-y-1">
          <div className="flex items-center justify-between gap-2">
            <span
              className={`text-[10px] font-semibold uppercase px-1.5 py-0.5 rounded border ${SEV_BADGE[f.severity]}`}
            >
              {f.severity}
            </span>
            <ProvenanceBadge provenance={f.provenance} dict={dict} />
          </div>
          <div className="text-xs font-semibold">{f.title}</div>
          <p className="text-[11px] qs-muted leading-snug">{f.description}</p>
          <div className="text-[10px] font-mono qs-muted break-all bg-black/15 rounded px-2 py-1">
            {f.evidence}
          </div>
          <div className="text-[11px] text-sky-400 leading-snug">{f.recommendation}</div>
        </div>
      ))}
    </div>
  );
}
