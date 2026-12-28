import type {
  AuthSession,
  BrowserObservedInfo,
  ExtensionSettings,
  LocalHistoryEntry,
  TlsScanResponse,
} from '../types';

export const DEFAULT_SETTINGS: ExtensionSettings = {
  apiBaseUrl: 'https://quantumshield-api-yghs.onrender.com',
  language: 'tr',
  theme: 'dark',
  headerInspectionConsent: false,
  watchedDomains: [],
  ai: {
    provider: 'gemini',
    apiKey: '',
    model: 'gemini-2.5-flash',
    customBaseUrl: '',
  },
};

const KEYS = {
  SETTINGS: 'qs_settings',
  AUTH: 'qs_auth',
  HISTORY: 'qs_history',
  TAB_OBSERVATIONS: 'qs_tab_observations',
  LAST_SCANS: 'qs_last_scans',
} as const;

function hasChromeStorage(): boolean {
  return typeof chrome !== 'undefined' && Boolean(chrome.storage?.local);
}

export async function loadSettings(): Promise<ExtensionSettings> {
  if (!hasChromeStorage()) return { ...DEFAULT_SETTINGS, ai: { ...DEFAULT_SETTINGS.ai } };
  const data = await chrome.storage.local.get(KEYS.SETTINGS);
  const stored = (data[KEYS.SETTINGS] as Partial<ExtensionSettings> | undefined) ?? {};
  const mergedUrl = stored.apiBaseUrl?.trim();
  const apiBaseUrl =
    !mergedUrl || mergedUrl === 'http://127.0.0.1:8000'
      ? DEFAULT_SETTINGS.apiBaseUrl
      : mergedUrl;
  return {
    ...DEFAULT_SETTINGS,
    ...stored,
    apiBaseUrl,
    ai: { ...DEFAULT_SETTINGS.ai, ...(stored.ai ?? {}) },
  };
}

export async function saveSettings(settings: ExtensionSettings): Promise<void> {
  if (!hasChromeStorage()) return;
  await chrome.storage.local.set({ [KEYS.SETTINGS]: settings });
}

export async function loadAuthSession(): Promise<AuthSession | null> {
  if (!hasChromeStorage()) return null;
  const data = await chrome.storage.local.get(KEYS.AUTH);
  return (data[KEYS.AUTH] as AuthSession | undefined) ?? null;
}

export async function saveAuthSession(session: AuthSession | null): Promise<void> {
  if (!hasChromeStorage()) return;
  if (session === null) {
    await chrome.storage.local.remove(KEYS.AUTH);
  } else {
    await chrome.storage.local.set({ [KEYS.AUTH]: session });
  }
}

export async function loadLocalHistory(): Promise<LocalHistoryEntry[]> {
  if (!hasChromeStorage()) return [];
  const data = await chrome.storage.local.get(KEYS.HISTORY);
  return (data[KEYS.HISTORY] as LocalHistoryEntry[] | undefined) ?? [];
}

export async function appendLocalHistory(entry: LocalHistoryEntry): Promise<LocalHistoryEntry[]> {
  const existing = await loadLocalHistory();
  const updated = [entry, ...existing.filter((item) => item.id !== entry.id)].slice(0, 50);
  if (hasChromeStorage()) {
    await chrome.storage.local.set({ [KEYS.HISTORY]: updated });
  }
  return updated;
}

export async function clearLocalHistory(): Promise<void> {
  if (!hasChromeStorage()) return;
  await chrome.storage.local.set({ [KEYS.HISTORY]: [] });
}

export async function loadTabObservation(tabId: number): Promise<BrowserObservedInfo | null> {
  if (!hasChromeStorage()) return null;
  const data = await chrome.storage.local.get(KEYS.TAB_OBSERVATIONS);
  const map = (data[KEYS.TAB_OBSERVATIONS] as Record<string, BrowserObservedInfo> | undefined) ?? {};
  return map[String(tabId)] ?? null;
}

export async function saveLastScanForDomain(scan: TlsScanResponse): Promise<void> {
  if (!hasChromeStorage()) return;
  const data = await chrome.storage.local.get(KEYS.LAST_SCANS);
  const map = (data[KEYS.LAST_SCANS] as Record<string, TlsScanResponse> | undefined) ?? {};
  map[scan.domain.toLowerCase()] = scan;
  // Keep at most 15 cached domain scans
  const entries = Object.entries(map).slice(-15);
  await chrome.storage.local.set({ [KEYS.LAST_SCANS]: Object.fromEntries(entries) });
}

export async function loadLastScanForDomain(domain: string): Promise<TlsScanResponse | null> {
  if (!hasChromeStorage()) return null;
  const data = await chrome.storage.local.get(KEYS.LAST_SCANS);
  const map = (data[KEYS.LAST_SCANS] as Record<string, TlsScanResponse> | undefined) ?? {};
  return map[domain.toLowerCase()] ?? null;
}
