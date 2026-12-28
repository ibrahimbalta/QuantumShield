import { useEffect, useState } from 'react';
import {
  CheckCircle2,
  Eye,
  EyeOff,
  Globe,
  Save,
  ShieldCheck,
  Sparkles,
  XCircle,
} from 'lucide-react';
import { SUPPORTED_LANGUAGES } from '../../i18n';
import type { TranslationDict } from '../../i18n/tr';
import { AI_PROVIDER_DEFAULTS, askAiAdvisor } from '../../services/ai';
import { checkBackendHealth } from '../../services/api';
import type { AiProvider, ExtensionSettings, Language, ThemeMode } from '../../types';

interface Props {
  settings: ExtensionSettings;
  dict: TranslationDict;
  onSave: (next: ExtensionSettings) => Promise<void>;
}

export function SettingsTab({ settings, dict, onSave }: Props) {
  const [draft, setDraft] = useState<ExtensionSettings>(settings);
  const [healthStatus, setHealthStatus] = useState<'idle' | 'ok' | 'error'>('idle');
  const [aiTestState, setAiTestState] = useState<{
    status: 'idle' | 'testing' | 'ok' | 'error';
    msg?: string;
  }>({ status: 'idle' });
  const [showKey, setShowKey] = useState(false);
  const [showAdvancedServer, setShowAdvancedServer] = useState(false);
  const [savedNotice, setSavedNotice] = useState(false);
  const [aiSavedNotice, setAiSavedNotice] = useState(false);

  // Sync draft whenever persisted settings finish loading from chrome.storage.local
  useEffect(() => {
    setDraft(settings);
  }, [settings]);

  const providerMeta = AI_PROVIDER_DEFAULTS[draft.ai.provider];
  const savedKeyMask =
    settings.ai.apiKey.trim().length > 6
      ? `${settings.ai.apiKey.trim().slice(0, 6)}••••`
      : settings.ai.apiKey.trim().length > 0
        ? '••••••'
        : null;

  async function handleTestBackend() {
    try {
      await checkBackendHealth(draft.apiBaseUrl);
      setHealthStatus('ok');
    } catch {
      setHealthStatus('error');
    }
  }

  async function handleQuickSaveAi() {
    const cleaned: ExtensionSettings = {
      ...draft,
      ai: {
        ...draft.ai,
        apiKey: draft.ai.apiKey.trim(),
        model: draft.ai.model.trim() || providerMeta.defaultModel,
        customBaseUrl: draft.ai.customBaseUrl.trim(),
      },
    };
    setDraft(cleaned);
    await onSave(cleaned);
    setAiSavedNotice(true);
    setTimeout(() => setAiSavedNotice(false), 2000);
  }

  async function handleTestAi() {
    // Save key first so users never lose it if they click Test without clicking Save
    await handleQuickSaveAi();
    setAiTestState({ status: 'testing' });
    try {
      await askAiAdvisor({
        config: { ...draft.ai, apiKey: draft.ai.apiKey.trim() },
        systemPrompt: 'Reply with OK only.',
        history: [],
        userMessage: 'Connection check',
      });
      setAiTestState({ status: 'ok' });
    } catch (err) {
      setAiTestState({
        status: 'error',
        msg: err instanceof Error ? err.message : 'AI connection failed',
      });
    }
  }

  function handleProviderChange(provider: AiProvider) {
    setDraft((prev) => ({
      ...prev,
      ai: {
        ...prev.ai,
        provider,
        model: AI_PROVIDER_DEFAULTS[provider].defaultModel,
        customBaseUrl:
          provider === 'custom' && !prev.ai.customBaseUrl
            ? AI_PROVIDER_DEFAULTS.custom.baseUrl
            : prev.ai.customBaseUrl,
      },
    }));
    setAiTestState({ status: 'idle' });
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const cleaned: ExtensionSettings = {
      ...draft,
      ai: {
        ...draft.ai,
        apiKey: draft.ai.apiKey.trim(),
        model: draft.ai.model.trim() || providerMeta.defaultModel,
        customBaseUrl: draft.ai.customBaseUrl.trim(),
      },
    };
    setDraft(cleaned);
    await onSave(cleaned);
    setSavedNotice(true);
    setTimeout(() => setSavedNotice(false), 1800);
  }

  return (
    <form onSubmit={handleSubmit} className="space-y-3">
      {/* AI BYOK Configuration */}
      <div className="qs-card rounded-xl p-3 space-y-2.5">
        <div className="flex items-center justify-between gap-2">
          <div className="text-xs font-semibold flex items-center gap-1.5 text-sky-400">
            <Sparkles className="w-3.5 h-3.5 shrink-0" />
            <span>{dict.settings.aiSectionTitle}</span>
          </div>
          {savedKeyMask && (
            <span className="text-[9px] px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-400 border border-emerald-500/30 whitespace-nowrap shrink-0">
              ✓ {savedKeyMask}
            </span>
          )}
        </div>

        <div className="grid grid-cols-2 gap-1.5">
          {(['gemini', 'openai', 'anthropic', 'custom'] as AiProvider[]).map((prov) => (
            <button
              key={prov}
              type="button"
              onClick={() => handleProviderChange(prov)}
              className={`py-1.5 px-2 text-[11px] rounded-lg border cursor-pointer truncate ${
                draft.ai.provider === prov
                  ? 'bg-sky-500 text-white border-sky-400 font-semibold'
                  : 'qs-card-alt qs-muted'
              }`}
            >
              {AI_PROVIDER_DEFAULTS[prov].label}
            </button>
          ))}
        </div>

        <div className="space-y-1">
          <label className="block text-[11px] qs-muted">{dict.settings.aiModel}</label>
          {providerMeta.models.length > 0 ? (
            <select
              value={draft.ai.model}
              onChange={(e) =>
                setDraft((prev) => ({ ...prev, ai: { ...prev.ai, model: e.target.value } }))
              }
              className="w-full px-2.5 py-1.5 text-xs font-mono rounded-lg qs-card-alt outline-none"
            >
              {providerMeta.models.map((m) => (
                <option key={m} value={m} className="bg-slate-900 text-slate-100">
                  {m}
                </option>
              ))}
            </select>
          ) : (
            <input
              type="text"
              value={draft.ai.model}
              onChange={(e) =>
                setDraft((prev) => ({ ...prev, ai: { ...prev.ai, model: e.target.value } }))
              }
              placeholder="llama-3.3-70b-versatile"
              className="w-full px-2.5 py-1.5 text-xs font-mono rounded-lg qs-card-alt outline-none"
            />
          )}
        </div>

        {draft.ai.provider === 'custom' && (
          <div className="space-y-1">
            <label className="block text-[11px] qs-muted">{dict.settings.aiCustomBaseUrl}</label>
            <input
              type="url"
              value={draft.ai.customBaseUrl}
              onChange={(e) =>
                setDraft((prev) => ({
                  ...prev,
                  ai: { ...prev.ai, customBaseUrl: e.target.value },
                }))
              }
              placeholder="https://api.groq.com/openai/v1"
              className="w-full px-2.5 py-1.5 text-xs font-mono rounded-lg qs-card-alt outline-none"
            />
          </div>
        )}

        <div className="space-y-1">
          <label className="block text-[11px] qs-muted">{dict.settings.aiApiKey}</label>
          <div className="flex gap-1.5">
            <input
              type={showKey ? 'text' : 'password'}
              value={draft.ai.apiKey}
              onChange={(e) => {
                setDraft((prev) => ({ ...prev, ai: { ...prev.ai, apiKey: e.target.value } }));
                setAiTestState({ status: 'idle' });
              }}
              placeholder={providerMeta.placeholderKey}
              autoComplete="off"
              className="flex-1 px-2.5 py-1.5 text-xs font-mono rounded-lg qs-card-alt outline-none"
            />
            <button
              type="button"
              onClick={() => setShowKey((v) => !v)}
              className="px-2 rounded-lg qs-card-alt qs-muted hover:text-sky-400 cursor-pointer"
              aria-label="Toggle API key visibility"
            >
              {showKey ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
            </button>
          </div>
        </div>

        <div className="flex items-center gap-1.5 flex-wrap">
          <button
            type="button"
            onClick={() => void handleQuickSaveAi()}
            className="px-3 py-1.5 text-[11px] font-semibold rounded-lg bg-sky-500 hover:bg-sky-400 text-white inline-flex items-center gap-1 cursor-pointer"
          >
            <Save className="w-3 h-3" />
            {aiSavedNotice ? dict.settings.saved : dict.settings.saveBtn}
          </button>
          <button
            type="button"
            disabled={aiTestState.status === 'testing'}
            onClick={() => void handleTestAi()}
            className="px-2.5 py-1.5 text-[11px] rounded-lg qs-card-alt hover:border-sky-400 cursor-pointer disabled:opacity-50"
          >
            {dict.settings.aiTestBtn}
          </button>
          {aiTestState.status === 'ok' && (
            <span className="text-[11px] text-emerald-400 inline-flex items-center gap-1">
              <CheckCircle2 className="w-3.5 h-3.5" />
              {dict.settings.aiTestOk}
            </span>
          )}
        </div>

        {aiTestState.status === 'error' && (
          <div className="text-[11px] text-rose-400 break-words">{aiTestState.msg}</div>
        )}

        <p className="text-[10px] qs-muted leading-snug">{dict.settings.aiKeyPrivacyNote}</p>
      </div>

      {/* Language & Theme */}
      <div className="qs-card rounded-xl p-3 space-y-2.5">
        <div className="text-xs font-semibold flex items-center gap-1.5">
          <Globe className="w-3.5 h-3.5 text-sky-400" />
          {dict.settings.language}
        </div>
        <div className="grid grid-cols-3 gap-1.5">
          {SUPPORTED_LANGUAGES.map((l) => (
            <button
              key={l.code}
              type="button"
              onClick={() => setDraft((prev) => ({ ...prev, language: l.code as Language }))}
              className={`py-1.5 text-xs rounded-lg border cursor-pointer ${
                draft.language === l.code
                  ? 'bg-sky-500 text-white border-sky-400 font-semibold'
                  : 'qs-card-alt qs-muted'
              }`}
            >
              {l.label}
            </button>
          ))}
        </div>

        <div className="text-xs font-semibold pt-1">{dict.settings.theme}</div>
        <div className="grid grid-cols-2 gap-1.5">
          {(['dark', 'light'] as ThemeMode[]).map((mode) => (
            <button
              key={mode}
              type="button"
              onClick={() => setDraft((prev) => ({ ...prev, theme: mode }))}
              className={`py-1.5 text-xs rounded-lg border cursor-pointer ${
                draft.theme === mode
                  ? 'bg-sky-500 text-white border-sky-400 font-semibold'
                  : 'qs-card-alt qs-muted'
              }`}
            >
              {mode === 'dark' ? dict.settings.darkNavy : dict.settings.lightWhite}
            </button>
          ))}
        </div>
      </div>

      {/* Advanced: Self-Hosted Enterprise Backend URL (collapsed by default) */}
      <div className="qs-card rounded-xl p-3 space-y-2">
        <button
          type="button"
          onClick={() => setShowAdvancedServer((v) => !v)}
          className="w-full flex items-center justify-between text-xs font-semibold qs-muted hover:text-sky-400 cursor-pointer"
        >
          <span>{dict.settings.apiUrl} (Enterprise / Self-Hosted)</span>
          <span>{showAdvancedServer ? '−' : '+'}</span>
        </button>
        {showAdvancedServer && (
          <div className="space-y-2 pt-1">
            <div className="flex gap-1.5">
              <input
                type="url"
                required
                value={draft.apiBaseUrl}
                onChange={(e) => {
                  setDraft((prev) => ({ ...prev, apiBaseUrl: e.target.value }));
                  setHealthStatus('idle');
                }}
                className="flex-1 px-2.5 py-1.5 text-xs font-mono rounded-lg qs-card-alt outline-none"
              />
              <button
                type="button"
                onClick={handleTestBackend}
                className="px-2.5 py-1.5 text-xs rounded-lg qs-card-alt hover:border-sky-400 cursor-pointer shrink-0"
              >
                {dict.settings.testConnection}
              </button>
            </div>
            {healthStatus === 'ok' && (
              <div className="text-[11px] text-emerald-400 flex items-center gap-1">
                <CheckCircle2 className="w-3.5 h-3.5" />
                {dict.settings.connected}
              </div>
            )}
            {healthStatus === 'error' && (
              <div className="text-[11px] text-rose-400 flex items-center gap-1">
                <XCircle className="w-3.5 h-3.5" />
                {dict.settings.disconnected}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Privacy & Consent */}
      <div className="qs-card rounded-xl p-3 space-y-2">
        <div className="text-xs font-semibold flex items-center gap-1.5">
          <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
          {dict.settings.privacyTitle}
        </div>
        <label className="flex items-start gap-2 text-xs cursor-pointer">
          <input
            type="checkbox"
            checked={draft.headerInspectionConsent}
            onChange={(e) =>
              setDraft((prev) => ({ ...prev, headerInspectionConsent: e.target.checked }))
            }
            className="mt-0.5"
          />
          <span>{dict.settings.headerConsentLabel}</span>
        </label>
        <p className="text-[11px] qs-muted leading-snug">{dict.settings.headerConsentDesc}</p>
      </div>

      <button
        type="submit"
        className="w-full py-2 rounded-xl bg-sky-500 hover:bg-sky-400 text-white text-xs font-semibold cursor-pointer"
      >
        {savedNotice ? dict.settings.saved : dict.settings.saveBtn}
      </button>
    </form>
  );
}
