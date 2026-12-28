import { Info } from 'lucide-react';
import type { TranslationDict } from '../../i18n/tr';

interface Props {
  dict: TranslationDict;
  extraLimitations?: string[];
}

export function LimitationsCard({ dict, extraLimitations }: Props) {
  return (
    <div className="qs-card-alt rounded-xl p-3 text-[11px]">
      <div className="flex items-center gap-1.5 font-semibold text-sky-400 mb-1">
        <Info className="w-3.5 h-3.5 shrink-0" />
        <span>{dict.inspect.limitationsTitle}</span>
      </div>
      <p className="qs-muted leading-relaxed">{dict.inspect.limitationsBody}</p>
      {extraLimitations && extraLimitations.length > 0 && (
        <ul className="mt-2 space-y-1 qs-muted list-disc pl-4">
          {extraLimitations.map((item, idx) => (
            <li key={idx}>{item}</li>
          ))}
        </ul>
      )}
    </div>
  );
}
