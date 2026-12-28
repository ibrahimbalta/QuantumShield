export type Provenance = 'observed' | 'backend_verified' | 'inferred' | 'unknown';
export type PqcStatus = 'detected' | 'not_detected' | 'unknown';
export type ConfidenceLevel = 'high' | 'medium' | 'low';
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'unknown';
export type Language = 'tr' | 'en' | 'de';
export type ThemeMode = 'dark' | 'light';
export type AiProvider = 'gemini' | 'openai' | 'anthropic' | 'custom';

export interface AiConfig {
  provider: AiProvider;
  apiKey: string;
  model: string;
  customBaseUrl: string;
}

export interface AiMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  timestamp: string;
  provider?: AiProvider;
  model?: string;
}

export interface TrackedValue<T = string | null> {
  value: T;
  provenance: Provenance;
  evidence?: string | null;
}

export interface FindingItem {
  id: string;
  severity: Severity;
  category: string;
  title: string;
  description: string;
  evidence: string;
  recommendation: string;
  provenance: Provenance;
}

export interface CertificateSummary {
  subject_cn?: string | null;
  issuer_cn?: string | null;
  issuer_org?: string | null;
  not_before?: string | null;
  not_after?: string | null;
  days_until_expiry?: number | null;
  is_expired?: boolean | null;
  signature_algorithm?: string | null;
  public_key_algorithm?: string | null;
  public_key_bits?: number | null;
  san_count: number;
  san_preview: string[];
  serial_number?: string | null;
  provenance: Provenance;
}

export interface DnsCaaSummary {
  present: boolean;
  records: string[];
  queried_domain?: string | null;
  error?: string | null;
  provenance: Provenance;
}

export interface PqcProbeDetail {
  attempted: boolean;
  server_responded_tls13: boolean;
  selected_group_id?: string | null;
  selected_group_name?: string | null;
  is_hybrid_pqc: boolean;
  is_hello_retry_request: boolean;
  offered_groups: string[];
  negotiated_cipher_suite?: string | null;
  error?: string | null;
  provenance: Provenance;
}

export interface ReadinessAssessmentSummary {
  overall_score: number;
  confidence: ConfidenceLevel;
  disclaimer: string;
  methodology: string;
  category_scores: Record<string, number>;
  assessment_summary: string;
  hndl_risk_note: string;
  limitations: string[];
  findings: FindingItem[];
  recommendations: string[];
}

export interface TlsScanResponse {
  scan_id: string;
  domain: string;
  port: number;
  resolved_ip?: string | null;
  scanned_at: string;
  connection_status: string;
  tls_version: TrackedValue<string | null>;
  supported_tls_versions: string[];
  legacy_tls_versions?: string[];
  dns_caa?: DnsCaaSummary;
  cipher_suite: TrackedValue<string | null>;
  key_exchange_group: TrackedValue<string | null>;
  pqc_key_establishment: PqcStatus;
  pqc_key_establishment_provenance: Provenance;
  pqc_digital_signature: PqcStatus;
  pqc_digital_signature_provenance: Provenance;
  pqc_auth_vs_kex_note: string;
  certificate: CertificateSummary;
  pqc_probe: PqcProbeDetail;
  readiness: ReadinessAssessmentSummary;
  authorized_submission: boolean;
  triggered_alerts: Array<{ severity: string; code: string; message: string }>;
}

export interface BatchScanItemResult {
  domain: string;
  status: 'completed' | 'blocked' | 'failed';
  error?: string | null;
  result?: TlsScanResponse | null;
}

export interface BatchScanResponse {
  total: number;
  succeeded: number;
  failed: number;
  items: BatchScanItemResult[];
}

export interface PartnerPublicItem {
  id: string;
  company_name: string;
  tagline: string;
  website_url: string;
  logo_url?: string | null;
  country: string;
  sort_order: number;
}

export interface PartnerAdminItem extends PartnerPublicItem {
  contact_name: string;
  contact_phone: string;
  contact_email: string;
  status: 'pending' | 'approved' | 'rejected';
  click_count: number;
  created_at: string;
  approved_at?: string | null;
}

export interface BrowserObservedInfo {
  url: string;
  domain: string;
  protocol: string;
  isHttps: boolean;
  hsts?: string | null;
  cspPresent?: boolean;
  xContentTypeOptions?: string | null;
  serverHeader?: string | null;
  observedAt: string;
}

export interface LocalHistoryEntry {
  id: string;
  domain: string;
  scannedAt: string;
  tlsVersion: string | null;
  keyExchangeGroup: string | null;
  pqcKeyEstablishment: PqcStatus;
  pqcDigitalSignature: PqcStatus;
  readinessScore: number;
  confidence: ConfidenceLevel;
  authorizedSubmission: boolean;
}

export interface AuthSession {
  accessToken: string;
  user: { id: string; email: string; full_name: string };
  organization: {
    id: string;
    name: string;
    industry: string;
    country: string;
    plan_tier: string;
  };
  role: string;
}

export interface AuthorizedDomainItem {
  id: string;
  domain: string;
  authorization_confirmed: boolean;
  criticality: 'low' | 'medium' | 'high' | 'critical';
  alert_on_no_pqc: boolean;
  alert_cert_expiry_days: number;
  alert_on_tls_below_13: boolean;
  created_at: string;
}

export interface ScanAlertItem {
  id: string;
  domain: string;
  scan_id?: string | null;
  severity: string;
  code: string;
  message: string;
  acknowledged: boolean;
  created_at: string;
}

export interface ExtensionSettings {
  apiBaseUrl: string;
  language: Language;
  theme: ThemeMode;
  headerInspectionConsent: boolean;
  watchedDomains: string[];
  ai: AiConfig;
}
