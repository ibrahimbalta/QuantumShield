import type { LocalHistoryEntry, TlsScanResponse } from '../types';

export interface ScanDiffSummary {
  previousScannedAt: string;
  scoreDelta: number;
  tlsChanged: boolean;
  previousTls: string | null;
  currentTls: string | null;
  kexChanged: boolean;
  previousKex: string | null;
  currentKex: string | null;
  pqcChanged: boolean;
  previousPqc: string;
  currentPqc: string;
}

export function computeScanDiff(
  current: TlsScanResponse,
  history: LocalHistoryEntry[]
): ScanDiffSummary | null {
  const prev = history.find(
    (entry) => entry.domain.toLowerCase() === current.domain.toLowerCase() && entry.id !== current.scan_id
  );
  if (!prev) return null;

  const currentTls = current.tls_version.value ?? null;
  const currentKex = current.key_exchange_group.value ?? null;

  return {
    previousScannedAt: prev.scannedAt,
    scoreDelta: current.readiness.overall_score - prev.readinessScore,
    tlsChanged: prev.tlsVersion !== currentTls,
    previousTls: prev.tlsVersion,
    currentTls,
    kexChanged: prev.keyExchangeGroup !== currentKex,
    previousKex: prev.keyExchangeGroup,
    currentKex,
    pqcChanged: prev.pqcKeyEstablishment !== current.pqc_key_establishment,
    previousPqc: prev.pqcKeyEstablishment,
    currentPqc: current.pqc_key_establishment,
  };
}
