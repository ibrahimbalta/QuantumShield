import type { BrowserObservedInfo, ExtensionSettings } from '../types';
import { DEFAULT_SETTINGS } from '../services/storage';

const TAB_OBS_KEY = 'qs_tab_observations';
const SETTINGS_KEY = 'qs_settings';

async function getSettings(): Promise<ExtensionSettings> {
  const data = await chrome.storage.local.get(SETTINGS_KEY);
  return { ...DEFAULT_SETTINGS, ...(data[SETTINGS_KEY] ?? {}) };
}

chrome.webRequest.onHeadersReceived.addListener(
  (details) => {
    if (details.tabId < 0 || details.type !== 'main_frame') return;

    void (async () => {
      const settings = await getSettings();
      const urlObj = new URL(details.url);
      const isHttps = urlObj.protocol === 'https:';

      // Set subtle badge only for insecure HTTP pages
      if (!isHttps) {
        await chrome.action.setBadgeText({ tabId: details.tabId, text: 'HTTP' });
        await chrome.action.setBadgeBackgroundColor({ tabId: details.tabId, color: '#DC2626' });
      } else {
        await chrome.action.setBadgeText({ tabId: details.tabId, text: '' });
      }

      // Privacy first: do not store header observations unless user granted explicit consent
      if (!settings.headerInspectionConsent) return;

      const headers = details.responseHeaders ?? [];
      const findHeader = (name: string): string | null => {
        const match = headers.find((h) => h.name.toLowerCase() === name);
        return match?.value ?? null;
      };

      const obs: BrowserObservedInfo = {
        url: details.url,
        domain: urlObj.hostname.toLowerCase(),
        protocol: urlObj.protocol.replace(':', '').toUpperCase(),
        isHttps,
        hsts: findHeader('strict-transport-security'),
        cspPresent: Boolean(findHeader('content-security-policy')),
        xContentTypeOptions: findHeader('x-content-type-options'),
        serverHeader: findHeader('server'),
        observedAt: new Date().toISOString(),
      };

      const existing = await chrome.storage.local.get(TAB_OBS_KEY);
      const map = (existing[TAB_OBS_KEY] as Record<string, BrowserObservedInfo> | undefined) ?? {};
      map[String(details.tabId)] = obs;
      await chrome.storage.local.set({ [TAB_OBS_KEY]: map });
    })();
  },
  { urls: ['https://*/*', 'http://*/*'], types: ['main_frame'] },
  ['responseHeaders']
);

chrome.tabs.onRemoved.addListener((tabId) => {
  void (async () => {
    const existing = await chrome.storage.local.get(TAB_OBS_KEY);
    const map = (existing[TAB_OBS_KEY] as Record<string, BrowserObservedInfo> | undefined) ?? {};
    if (map[String(tabId)]) {
      delete map[String(tabId)];
      await chrome.storage.local.set({ [TAB_OBS_KEY]: map });
    }
  })();
});
