import { useState } from 'react';
import { AlertTriangle, Bot, KeyRound, Send, Settings, Sparkles } from 'lucide-react';
import type { TranslationDict } from '../../i18n/tr';
import { AI_PROVIDER_DEFAULTS, askAiAdvisor, buildAdvisorSystemPrompt } from '../../services/ai';
import type {
  AiConfig,
  AiMessage,
  AiProvider,
  BrowserObservedInfo,
  Language,
  TlsScanResponse,
} from '../../types';

interface Props {
  scanResult: TlsScanResponse | null;
  observed: BrowserObservedInfo | null;
  aiConfig: AiConfig;
  language: Language;
  dict: TranslationDict;
  onOpenSettings: () => void;
  onSaveAiConfig: (nextAi: AiConfig) => Promise<void>;
}

export function AiAdvisorTab({
  scanResult,
  observed,
  aiConfig,
  language,
  dict,
  onOpenSettings,
  onSaveAiConfig,
}: Props) {
  const [messages, setMessages] = useState<AiMessage[]>([]);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [inlineProvider, setInlineProvider] = useState<AiProvider>(aiConfig.provider);
  const [inlineKey, setInlineKey] = useState('');

  const hasKey = aiConfig.provider === 'custom' || aiConfig.apiKey.trim().length > 0;
  const providerMeta = AI_PROVIDER_DEFAULTS[aiConfig.provider];

  if (!scanResult) {
    return (
      <div className="qs-card rounded-xl p-5 text-center space-y-2">
        <Bot className="w-7 h-7 text-sky-400 mx-auto" />
        <div className="text-xs font-semibold">{dict.ai.title}</div>
        <p className="text-[11px] qs-muted">{dict.ai.noScanYet}</p>
      </div>
    );
  }

  if (!hasKey) {
    return (
      <div className="qs-card rounded-xl p-3.5 space-y-3">
        <div className="text-center space-y-1">
          <Sparkles className="w-6 h-6 text-sky-400 mx-auto" />
          <div className="text-xs font-semibold">{dict.ai.noKeyTitle}</div>
          <p className="text-[11px] qs-muted leading-snug">{dict.ai.noKeyDesc}</p>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (!inlineKey.trim()) return;
            void onSaveAiConfig({
              ...aiConfig,
              provider: inlineProvider,
              model: AI_PROVIDER_DEFAULTS[inlineProvider].defaultModel,
              apiKey: inlineKey.trim(),
            });
          }}
          className="space-y-2"
        >
          <div className="grid grid-cols-3 gap-1">
            {(['gemini', 'openai', 'anthropic'] as AiProvider[]).map((prov) => (
              <button
                key={prov}
                type="button"
                onClick={() => setInlineProvider(prov)}
                className={`py-1 text-[10px] rounded-lg border cursor-pointer ${
                  inlineProvider === prov
                    ? 'bg-sky-500 text-white border-sky-400 font-semibold'
                    : 'qs-card-alt qs-muted'
                }`}
              >
                {AI_PROVIDER_DEFAULTS[prov].label.split(' ')[0]}
              </button>
            ))}
          </div>

          <input
            type="password"
            value={inlineKey}
            onChange={(e) => setInlineKey(e.target.value)}
            placeholder={AI_PROVIDER_DEFAULTS[inlineProvider].placeholderKey}
            autoComplete="off"
            className="w-full px-2.5 py-1.5 text-xs font-mono rounded-lg qs-card-alt outline-none"
          />

          <div className="flex gap-1.5">
            <button
              type="submit"
              disabled={!inlineKey.trim()}
              className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg bg-sky-500 hover:bg-sky-400 text-white text-xs font-semibold cursor-pointer disabled:opacity-40"
            >
              <KeyRound className="w-3.5 h-3.5" />
              {dict.settings.saveBtn}
            </button>
            <button
              type="button"
              onClick={onOpenSettings}
              className="px-2.5 py-1.5 rounded-lg qs-card-alt hover:border-sky-400 text-xs inline-flex items-center gap-1 cursor-pointer"
              title={dict.ai.goToSettings}
            >
              <Settings className="w-3.5 h-3.5" />
            </button>
          </div>
        </form>
      </div>
    );
  }

  async function sendQuestion(question: string) {
    const trimmed = question.trim();
    if (!trimmed || loading || !scanResult) return;

    setError(null);
    setLoading(true);
    const userMsg: AiMessage = {
      id: `u-${Date.now()}`,
      role: 'user',
      content: trimmed,
      timestamp: new Date().toISOString(),
    };
    const nextHistory = [...messages, userMsg];
    setMessages(nextHistory);
    setInput('');

    try {
      const systemPrompt = buildAdvisorSystemPrompt(scanResult, observed, language);
      const reply = await askAiAdvisor({
        config: aiConfig,
        systemPrompt,
        history: messages.map((m) => ({ role: m.role, content: m.content })),
        userMessage: trimmed,
      });

      setMessages((prev) => [
        ...prev,
        {
          id: `a-${Date.now()}`,
          role: 'assistant',
          content: reply,
          timestamp: new Date().toISOString(),
          provider: aiConfig.provider,
          model: aiConfig.model || providerMeta.defaultModel,
        },
      ]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'AI request failed');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-2.5">
      <div className="qs-card rounded-xl p-2.5 flex items-center justify-between gap-2">
        <div className="min-w-0">
          <div className="text-xs font-semibold flex items-center gap-1.5">
            <Sparkles className="w-3.5 h-3.5 text-sky-400 shrink-0" />
            <span className="truncate">{scanResult.domain}</span>
          </div>
          <div className="text-[10px] qs-muted truncate">{dict.ai.evidenceNote}</div>
        </div>
        <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-sky-500/15 text-sky-400 border border-sky-500/30 whitespace-nowrap shrink-0">
          {providerMeta.label.split(' ')[0]} · {aiConfig.model || providerMeta.defaultModel}
        </span>
      </div>

      {/* Quick Prompts */}
      <div className="grid grid-cols-1 gap-1.5">
        {dict.ai.quickPrompts.map((prompt, idx) => (
          <button
            key={idx}
            type="button"
            disabled={loading}
            onClick={() => void sendQuestion(prompt)}
            className="text-left text-[11px] px-2.5 py-1.5 rounded-lg qs-card hover:border-sky-400/70 transition-colors cursor-pointer disabled:opacity-50"
          >
            ✨ {prompt}
          </button>
        ))}
      </div>

      {/* Conversation */}
      {messages.length > 0 && (
        <div className="space-y-2">
          {messages.map((m) => (
            <div
              key={m.id}
              className={`rounded-xl p-2.5 text-[11px] leading-relaxed whitespace-pre-wrap ${
                m.role === 'user'
                  ? 'bg-sky-500/15 border border-sky-500/30 ml-5'
                  : 'qs-card mr-2'
              }`}
            >
              {m.content}
            </div>
          ))}
        </div>
      )}

      {loading && (
        <div className="qs-card-alt rounded-xl p-2.5 text-[11px] text-sky-400 animate-pulse">
          {dict.ai.thinking}
        </div>
      )}

      {error && (
        <div className="rounded-xl p-2.5 bg-rose-500/15 border border-rose-500/35 text-rose-300 text-[11px] flex items-start gap-1.5">
          <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
          <span>{error}</span>
        </div>
      )}

      <form
        onSubmit={(e) => {
          e.preventDefault();
          void sendQuestion(input);
        }}
        className="flex gap-1.5"
      >
        <input
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder={dict.ai.inputPlaceholder}
          disabled={loading}
          className="flex-1 px-2.5 py-1.5 text-xs rounded-lg qs-card-alt outline-none"
        />
        <button
          type="submit"
          disabled={loading || !input.trim()}
          className="px-3 py-1.5 rounded-lg bg-sky-500 hover:bg-sky-400 text-white text-xs font-semibold inline-flex items-center gap-1 cursor-pointer disabled:opacity-40"
        >
          <Send className="w-3.5 h-3.5" />
        </button>
      </form>
    </div>
  );
}
