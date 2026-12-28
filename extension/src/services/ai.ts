import type {
  AiConfig,
  AiProvider,
  BrowserObservedInfo,
  Language,
  TlsScanResponse,
} from '../types';

export const AI_PROVIDER_DEFAULTS: Record<
  AiProvider,
  { label: string; defaultModel: string; models: string[]; placeholderKey: string; baseUrl: string }
> = {
  gemini: {
    label: 'Google Gemini',
    defaultModel: 'gemini-2.5-flash',
    models: ['gemini-2.5-flash', 'gemini-2.5-pro', 'gemini-2.0-flash'],
    placeholderKey: 'AIzaSy...',
    baseUrl: 'https://generativelanguage.googleapis.com/v1beta',
  },
  openai: {
    label: 'OpenAI',
    defaultModel: 'gpt-4o-mini',
    models: ['gpt-4o-mini', 'gpt-4o', 'gpt-4.1-mini', 'gpt-4.1'],
    placeholderKey: 'sk-...',
    baseUrl: 'https://api.openai.com/v1',
  },
  anthropic: {
    label: 'Anthropic Claude',
    defaultModel: 'claude-3-5-haiku-latest',
    models: ['claude-3-5-haiku-latest', 'claude-3-7-sonnet-latest'],
    placeholderKey: 'sk-ant-...',
    baseUrl: 'https://api.anthropic.com/v1',
  },
  custom: {
    label: 'Custom OpenAI-Compatible',
    defaultModel: 'llama-3.3-70b-versatile',
    models: [],
    placeholderKey: 'sk-... (optional for local Ollama)',
    baseUrl: 'https://api.groq.com/openai/v1',
  },
};

const LANG_NAME: Record<Language, string> = {
  tr: 'Turkish',
  en: 'English',
  de: 'German',
};

export function buildAdvisorSystemPrompt(
  scan: TlsScanResponse,
  observed: BrowserObservedInfo | null,
  language: Language
): string {
  const contextPayload = {
    domain: scan.domain,
    port: scan.port,
    scanned_at: scan.scanned_at,
    connection_status: scan.connection_status,
    tls_version: scan.tls_version,
    supported_tls_versions: scan.supported_tls_versions,
    cipher_suite: scan.cipher_suite,
    key_exchange_group: scan.key_exchange_group,
    pqc_key_establishment: scan.pqc_key_establishment,
    pqc_digital_signature: scan.pqc_digital_signature,
    pqc_auth_vs_kex_note: scan.pqc_auth_vs_kex_note,
    certificate: scan.certificate,
    readiness: {
      overall_score: scan.readiness.overall_score,
      confidence: scan.readiness.confidence,
      category_scores: scan.readiness.category_scores,
      findings: scan.readiness.findings,
      recommendations: scan.readiness.recommendations,
      limitations: scan.readiness.limitations,
    },
    browser_observed_headers: observed
      ? {
          hsts: observed.hsts ?? null,
          csp_present: observed.cspPresent ?? false,
          x_content_type_options: observed.xContentTypeOptions ?? null,
        }
      : 'not_observed_or_consent_disabled',
  };

  return [
    'You are QuantumShield AI Security Advisor, an enterprise Post-Quantum Cryptography (PQC) and TLS cybersecurity specialist.',
    `Respond strictly in ${LANG_NAME[language]}.`,
    'STRICT EVIDENCE & ANTI-HALLUCINATION RULES:',
    '1. Base every claim ONLY on the verified JSON scan data below and established NIST standards (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA, RFC 8446 TLS 1.3).',
    '2. NEVER invent vulnerabilities, internal server configurations, compliance certifications, or unobserved cryptographic properties.',
    '3. Clearly distinguish between hybrid PQC key establishment (e.g., X25519MLKEM768) and quantum-resistant certificate authentication (ML-DSA / SLH-DSA).',
    '4. Never claim that intercepted traffic has actually been collected or decrypted when discussing Harvest Now, Decrypt Later (HNDL).',
    '5. Structure answers concisely with: Evidence, Risk Level, Actionable Steps, and Confidence/Limitations.',
    '',
    'VERIFIED SCAN DATA (JSON):',
    JSON.stringify(contextPayload, null, 2),
  ].join('\n');
}

export async function askAiAdvisor(params: {
  config: AiConfig;
  systemPrompt: string;
  history: Array<{ role: 'user' | 'assistant'; content: string }>;
  userMessage: string;
}): Promise<string> {
  const { config, systemPrompt, history, userMessage } = params;
  const apiKey = config.apiKey.trim();
  const model = (config.model || AI_PROVIDER_DEFAULTS[config.provider].defaultModel).trim();

  if (config.provider !== 'custom' && !apiKey) {
    throw new Error('API key is missing. Add your API key in the Settings tab.');
  }

  if (config.provider === 'gemini') {
    const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`;
    const contents = [
      ...history.map((m) => ({
        role: m.role === 'assistant' ? 'model' : 'user',
        parts: [{ text: m.content }],
      })),
      { role: 'user', parts: [{ text: userMessage }] },
    ];

    const res = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-goog-api-key': apiKey,
      },
      body: JSON.stringify({
        system_instruction: { parts: [{ text: systemPrompt }] },
        contents,
        generationConfig: { temperature: 0.2, maxOutputTokens: 1024 },
      }),
    });

    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data?.error?.message || `Gemini API error (HTTP ${res.status})`);
    }
    const text = data?.candidates?.[0]?.content?.parts
      ?.map((p: { text?: string }) => p.text ?? '')
      .join('')
      .trim();
    if (!text) throw new Error('Gemini returned an empty response.');
    return text;
  }

  if (config.provider === 'anthropic') {
    const res = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': apiKey,
        'anthropic-version': '2023-06-01',
        'anthropic-dangerous-direct-browser-access': 'true',
      },
      body: JSON.stringify({
        model,
        max_tokens: 1024,
        temperature: 0.2,
        system: systemPrompt,
        messages: [
          ...history.map((m) => ({ role: m.role, content: m.content })),
          { role: 'user', content: userMessage },
        ],
      }),
    });

    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data?.error?.message || `Anthropic API error (HTTP ${res.status})`);
    }
    const text = data?.content
      ?.map((b: { text?: string }) => b.text ?? '')
      .join('')
      .trim();
    if (!text) throw new Error('Anthropic returned an empty response.');
    return text;
  }

  // OpenAI or Custom OpenAI-Compatible endpoint
  const baseUrl =
    config.provider === 'openai'
      ? AI_PROVIDER_DEFAULTS.openai.baseUrl
      : (config.customBaseUrl || AI_PROVIDER_DEFAULTS.custom.baseUrl).trim().replace(/\/+$/, '');

  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (apiKey) {
    headers['Authorization'] = `Bearer ${apiKey}`;
  }

  const res = await fetch(`${baseUrl}/chat/completions`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      model,
      temperature: 0.2,
      max_tokens: 1024,
      messages: [
        { role: 'system', content: systemPrompt },
        ...history.map((m) => ({ role: m.role, content: m.content })),
        { role: 'user', content: userMessage },
      ],
    }),
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data?.error?.message || `OpenAI-compatible API error (HTTP ${res.status})`);
  }
  const text = data?.choices?.[0]?.message?.content?.trim();
  if (!text) throw new Error('Model returned an empty response.');
  return text;
}
