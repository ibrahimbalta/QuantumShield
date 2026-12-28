import { describe, expect, it } from 'vitest';
import { getDict, SUPPORTED_LANGUAGES } from '../src/i18n';
import { AI_PROVIDER_DEFAULTS, buildAdvisorSystemPrompt } from '../src/services/ai';
import { extractInspectableDomain } from '../src/services/api';
import { buildCycloneDxCbom } from '../src/services/cbom';
import { computeScanDiff } from '../src/services/diff';
import { buildBatchCsv, buildPrintableReportHtml } from '../src/services/report';
import type { TlsScanResponse } from '../src/types';

const SAMPLE_SCAN: TlsScanResponse = {
  scan_id: '12345678-test-scan',
  domain: 'example.com',
  port: 443,
  resolved_ip: '93.184.216.34',
  scanned_at: '2026-12-28T15:00:00Z',
  connection_status: 'https_verified',
  tls_version: { value: 'TLSv1.3', provenance: 'backend_verified' },
  supported_tls_versions: ['TLSv1.3'],
  cipher_suite: { value: 'TLS_AES_256_GCM_SHA384', provenance: 'backend_verified' },
  key_exchange_group: { value: 'secp256r1', provenance: 'backend_verified' },
  pqc_key_establishment: 'not_detected',
  pqc_key_establishment_provenance: 'backend_verified',
  pqc_digital_signature: 'not_detected',
  pqc_digital_signature_provenance: 'backend_verified',
  pqc_auth_vs_kex_note: 'Classical only.',
  certificate: {
    subject_cn: 'example.com',
    signature_algorithm: 'ecdsa-with-SHA256',
    san_count: 1,
    san_preview: ['example.com'],
    provenance: 'backend_verified',
  },
  pqc_probe: {
    attempted: true,
    server_responded_tls13: true,
    selected_group_name: 'secp256r1',
    is_hybrid_pqc: false,
    is_hello_retry_request: true,
    offered_groups: ['X25519MLKEM768', 'secp256r1'],
    provenance: 'backend_verified',
  },
  readiness: {
    overall_score: 58,
    confidence: 'high',
    disclaimer: 'Not a certified security guarantee.',
    methodology: 'Weighted',
    category_scores: { tls_protocol: 100, pqc_key_establishment: 15 },
    assessment_summary: 'Classical TLS 1.3.',
    hndl_risk_note: 'HNDL risk note.',
    limitations: ['External scan only.'],
    findings: [],
    recommendations: ['Enable X25519MLKEM768'],
  },
  authorized_submission: false,
  triggered_alerts: [],
};

describe('QuantumShield Browser Guard v1.1', () => {
  it('extracts inspectable HTTPS and HTTP domains while rejecting chrome:// and localhost', () => {
    expect(extractInspectableDomain('https://Cloudflare.com/security')).toEqual({
      domain: 'cloudflare.com',
      protocol: 'HTTPS',
      isHttps: true,
    });
    expect(extractInspectableDomain('http://example.org/test')).toEqual({
      domain: 'example.org',
      protocol: 'HTTP',
      isHttps: false,
    });
    expect(extractInspectableDomain('chrome://extensions')).toBeNull();
    expect(extractInspectableDomain('http://localhost:3000')).toBeNull();
    expect(extractInspectableDomain('http://127.0.0.1:8000')).toBeNull();
    expect(extractInspectableDomain(undefined)).toBeNull();
  });

  it('provides complete TR, EN, and DE translation dictionaries including AI strings', () => {
    expect(SUPPORTED_LANGUAGES.map((l) => l.code)).toEqual(['tr', 'en', 'de']);
    for (const lang of ['tr', 'en', 'de'] as const) {
      const dict = getDict(lang);
      expect(dict.appName).toBe('QuantumShield Browser Guard');
      expect(dict.ai.quickPrompts.length).toBeGreaterThanOrEqual(4);
      expect(dict.settings.aiSectionTitle.length).toBeGreaterThan(5);
    }
  });

  it('builds an evidence-grounded AI system prompt with anti-hallucination guardrails', () => {
    const prompt = buildAdvisorSystemPrompt(SAMPLE_SCAN, null, 'tr');
    expect(prompt).toContain('Respond strictly in Turkish');
    expect(prompt).toContain('NEVER invent vulnerabilities');
    expect(prompt).toContain('"domain": "example.com"');
    expect(prompt).toContain('"secp256r1"');
    expect(Object.keys(AI_PROVIDER_DEFAULTS)).toEqual(['gemini', 'openai', 'anthropic', 'custom']);
  });

  it('generates a printable HTML/PDF security report with escaped metadata', () => {
    const html = buildPrintableReportHtml(SAMPLE_SCAN);
    expect(html).toContain('QuantumShield TLS & Post-Quantum Readiness Report');
    expect(html).toContain('example.com');
    expect(html).toContain('58 / 100');
    expect(html).toContain('Not a certified security guarantee.');
  });

  it('builds valid CycloneDX 1.6 CBOM JSON, batch CSV, and Scan Diff', () => {
    const cbom = buildCycloneDxCbom(SAMPLE_SCAN);
    expect(cbom.bomFormat).toBe('CycloneDX');
    expect(cbom.specVersion).toBe('1.6');
    expect(Array.isArray(cbom.components)).toBe(true);
    expect((cbom.components as unknown[]).length).toBe(3);

    const csv = buildBatchCsv([{ domain: 'example.com', status: 'completed', result: SAMPLE_SCAN }]);
    expect(csv).toContain('"Domain","Status","Readiness Score"');
    expect(csv).toContain('"example.com","completed","58"');

    const diff = computeScanDiff(SAMPLE_SCAN, [
      {
        id: 'old-scan-id',
        domain: 'example.com',
        scannedAt: '2026-12-20T10:00:00Z',
        tlsVersion: 'TLSv1.2',
        keyExchangeGroup: null,
        pqcKeyEstablishment: 'not_detected',
        pqcDigitalSignature: 'not_detected',
        readinessScore: 40,
        confidence: 'medium',
        authorizedSubmission: false,
      },
    ]);
    expect(diff).not.toBeNull();
    expect(diff?.scoreDelta).toBe(18);
    expect(diff?.tlsChanged).toBe(true);
    expect(diff?.kexChanged).toBe(true);
  });
});
