import type {
  AuthSession,
  AuthorizedDomainItem,
  BatchScanResponse,
  PartnerAdminItem,
  PartnerPublicItem,
  ScanAlertItem,
  TlsScanResponse,
} from '../types';

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

function normalizeBaseUrl(url: string): string {
  return url.trim().replace(/\/+$/, '');
}

async function request<T>(
  baseUrl: string,
  path: string,
  options: RequestInit = {},
  token?: string
): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...((options.headers as Record<string, string>) ?? {}),
  };
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  const res = await fetch(`${normalizeBaseUrl(baseUrl)}${path}`, {
    ...options,
    headers,
  });

  if (res.status === 204) {
    return undefined as T;
  }

  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    const detail = typeof body?.detail === 'string' ? body.detail : `HTTP ${res.status}`;
    throw new ApiError(detail, res.status);
  }
  return body as T;
}

export async function checkBackendHealth(baseUrl: string): Promise<{ status: string; version?: string }> {
  return request(baseUrl, '/health', { method: 'GET' });
}

export async function runTlsScan(
  baseUrl: string,
  payload: {
    domain: string;
    port?: number;
    authorized_submission?: boolean;
    authorization_confirmed?: boolean;
  },
  token?: string
): Promise<TlsScanResponse> {
  return request<TlsScanResponse>(
    baseUrl,
    '/api/v1/scans/tls',
    { method: 'POST', body: JSON.stringify(payload) },
    token
  );
}

export async function runBatchTlsScan(
  baseUrl: string,
  payload: { domains: string[]; port?: number },
  token?: string
): Promise<BatchScanResponse> {
  return request<BatchScanResponse>(
    baseUrl,
    '/api/v1/scans/batch',
    { method: 'POST', body: JSON.stringify(payload) },
    token
  );
}

export async function registerOrganization(
  baseUrl: string,
  payload: {
    email: string;
    password: string;
    full_name: string;
    organization_name: string;
    country: string;
  }
): Promise<AuthSession> {
  const data = await request<{
    access_token: string;
    user: AuthSession['user'];
    organization: AuthSession['organization'];
    role: string;
  }>(baseUrl, '/api/v1/auth/register', { method: 'POST', body: JSON.stringify(payload) });

  return {
    accessToken: data.access_token,
    user: data.user,
    organization: data.organization,
    role: data.role,
  };
}

export async function loginUser(
  baseUrl: string,
  payload: { email: string; password: string }
): Promise<AuthSession> {
  const data = await request<{
    access_token: string;
    user: AuthSession['user'];
    organization: AuthSession['organization'];
    role: string;
  }>(baseUrl, '/api/v1/auth/login', { method: 'POST', body: JSON.stringify(payload) });

  return {
    accessToken: data.access_token,
    user: data.user,
    organization: data.organization,
    role: data.role,
  };
}

export async function listAuthorizedDomains(
  baseUrl: string,
  token: string
): Promise<AuthorizedDomainItem[]> {
  return request<AuthorizedDomainItem[]>(baseUrl, '/api/v1/domains', { method: 'GET' }, token);
}

export async function addAuthorizedDomain(
  baseUrl: string,
  token: string,
  payload: {
    domain: string;
    authorization_confirmed: boolean;
    criticality?: 'low' | 'medium' | 'high' | 'critical';
    alert_on_no_pqc?: boolean;
    alert_cert_expiry_days?: number;
    alert_on_tls_below_13?: boolean;
  }
): Promise<AuthorizedDomainItem> {
  return request<AuthorizedDomainItem>(
    baseUrl,
    '/api/v1/domains',
    { method: 'POST', body: JSON.stringify(payload) },
    token
  );
}

export async function deleteAuthorizedDomain(
  baseUrl: string,
  token: string,
  domainId: string
): Promise<void> {
  return request<void>(baseUrl, `/api/v1/domains/${domainId}`, { method: 'DELETE' }, token);
}

export async function listAlerts(baseUrl: string, token: string): Promise<ScanAlertItem[]> {
  return request<ScanAlertItem[]>(baseUrl, '/api/v1/alerts', { method: 'GET' }, token);
}

export async function acknowledgeAlert(
  baseUrl: string,
  token: string,
  alertId: string
): Promise<ScanAlertItem> {
  return request<ScanAlertItem>(
    baseUrl,
    `/api/v1/alerts/${alertId}/acknowledge`,
    { method: 'POST' },
    token
  );
}

export async function listApprovedPartners(baseUrl: string): Promise<PartnerPublicItem[]> {
  return request<PartnerPublicItem[]>(baseUrl, '/api/v1/partners', { method: 'GET' });
}

export async function applyAsPartner(
  baseUrl: string,
  payload: {
    company_name: string;
    tagline: string;
    website_url: string;
    logo_url?: string;
    contact_name: string;
    contact_phone: string;
    contact_email: string;
    country: string;
  }
): Promise<PartnerAdminItem> {
  return request<PartnerAdminItem>(baseUrl, '/api/v1/partners/apply', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function trackPartnerClick(baseUrl: string, partnerId: string): void {
  void fetch(`${normalizeBaseUrl(baseUrl)}/api/v1/partners/${partnerId}/click`, {
    method: 'POST',
  }).catch(() => {});
}

export function extractInspectableDomain(rawUrl: string | undefined): {
  domain: string;
  protocol: string;
  isHttps: boolean;
} | null {
  if (!rawUrl) return null;
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
    if (!u.hostname || u.hostname === 'localhost' || u.hostname === '127.0.0.1') return null;
    return {
      domain: u.hostname.toLowerCase(),
      protocol: u.protocol.replace(':', '').toUpperCase(),
      isHttps: u.protocol === 'https:',
    };
  } catch {
    return null;
  }
}
