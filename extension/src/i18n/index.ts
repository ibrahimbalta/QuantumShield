import type { Language } from '../types';
import { de } from './de';
import { en } from './en';
import { tr, type TranslationDict } from './tr';

const DICTS: Record<Language, TranslationDict> = { tr, en, de };

export function getDict(lang: Language): TranslationDict {
  return DICTS[lang] ?? tr;
}

export const SUPPORTED_LANGUAGES: Array<{ code: Language; label: string }> = [
  { code: 'tr', label: 'Türkçe' },
  { code: 'en', label: 'English' },
  { code: 'de', label: 'Deutsch' },
];
