import type { TranslationDict } from '../../i18n/tr';
import type { Provenance } from '../../types';

interface Props {
  provenance: Provenance;
  dict: TranslationDict;
}

const STYLES: Record<Provenance, string> = {
  observed: 'bg-sky-500/15 text-sky-400 border-sky-500/30',
  backend_verified: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
  inferred: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
  unknown: 'bg-slate-500/15 text-slate-400 border-slate-500/30',
};

export function ProvenanceBadge({ provenance, dict }: Props) {
  return (
    <span
      className={`inline-flex items-center px-1.5 py-0.5 text-[9px] font-medium rounded border whitespace-nowrap shrink-0 ${STYLES[provenance]}`}
    >
      {dict.provenance[provenance]}
    </span>
  );
}
