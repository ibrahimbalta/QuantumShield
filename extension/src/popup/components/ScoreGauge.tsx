import type { TranslationDict } from '../../i18n/tr';
import type { ConfidenceLevel } from '../../types';

interface Props {
  score: number;
  confidence: ConfidenceLevel;
  dict: TranslationDict;
}

export function ScoreGauge({ score, confidence, dict }: Props) {
  const clamped = Math.max(0, Math.min(100, score));
  const bands = dict.inspect.scoreBands;

  const band =
    clamped >= 80
      ? {
          colorClass: 'text-emerald-400 stroke-emerald-400',
          boxClass: 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300',
          title: bands.strongTitle,
          desc: bands.strongDesc,
        }
      : clamped >= 55
        ? {
            colorClass: 'text-amber-400 stroke-amber-400',
            boxClass: 'bg-amber-500/10 border-amber-500/30 text-amber-300',
            title: bands.moderateTitle,
            desc: bands.moderateDesc,
          }
        : clamped >= 40
          ? {
              colorClass: 'text-orange-400 stroke-orange-400',
              boxClass: 'bg-orange-500/10 border-orange-500/30 text-orange-300',
              title: bands.modernizeTitle,
              desc: bands.modernizeDesc,
            }
          : {
              colorClass: 'text-rose-400 stroke-rose-400',
              boxClass: 'bg-rose-500/10 border-rose-500/30 text-rose-300',
              title: bands.criticalTitle,
              desc: bands.criticalDesc,
            };

  const radius = 30;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference - (clamped / 100) * circumference;

  return (
    <div className="qs-card rounded-xl p-3 space-y-2.5">
      <div className="flex items-center gap-3">
        <div className="relative w-[70px] h-[70px] shrink-0 flex items-center justify-center">
          <svg className="w-full h-full -rotate-90" viewBox="0 0 72 72">
            <circle
              cx="36"
              cy="36"
              r={radius}
              fill="none"
              stroke="currentColor"
              strokeWidth="6"
              className="opacity-15"
            />
            <circle
              cx="36"
              cy="36"
              r={radius}
              fill="none"
              strokeWidth="6"
              strokeLinecap="round"
              strokeDasharray={circumference}
              strokeDashoffset={dashOffset}
              className={band.colorClass}
            />
          </svg>
          <span className={`absolute text-lg font-bold ${band.colorClass.split(' ')[0]}`}>
            {clamped}
          </span>
        </div>
        <div className="min-w-0 flex-1">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold">{dict.inspect.readinessScore}</span>
            <span className="text-[10px] px-1.5 py-0.5 rounded bg-sky-500/15 text-sky-400 border border-sky-500/30 whitespace-nowrap shrink-0">
              {dict.confidence[confidence]}
            </span>
          </div>
          <p className="text-[10px] qs-muted mt-1 leading-snug">{dict.inspect.notAGuarantee}</p>
        </div>
      </div>

      {/* Plain-language band interpretation */}
      <div className={`rounded-lg border px-2.5 py-2 space-y-0.5 ${band.boxClass}`}>
        <div className="text-[11px] font-semibold">{band.title}</div>
        <p className="text-[10px] opacity-90 leading-snug">{band.desc}</p>
      </div>
    </div>
  );
}
