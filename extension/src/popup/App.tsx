import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Building2,
  CheckCircle2,
  Clock,
  Download,
  FileKey2,
  FileText,
  GitCompare,
  Lock,
  RefreshCw,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { getDict } from '../i18n';
import { extractInspectableDomain, runTlsScan } from '../services/api';
import { exportScanAsCbom } from '../services/cbom';
import { computeScanDiff, type ScanDiffSummary } from '../services/diff';
import { exportScanAsJson, openPrintablePdfReport } from '../services/report';
import {
  appendLocalHistory,
  clearLocalHistory,
  DEFAULT_SETTINGS,
  loadAuthSession,
  loadLastScanForDomain,
  loadLocalHistory,
  loadSettings,
  loadTabObservation,
  saveAuthSession,
  saveLastScanForDomain,
  saveSettings,
} from '../services/storage';
import type {
  AuthSession,
  BrowserObservedInfo,
  ExtensionSettings,
  LocalHistoryEntry,
  TlsScanResponse,
} from '../types';
import { AiAdvisorTab } from './components/AiAdvisorTab';
import { AuthOrgTab } from './components/AuthOrgTab';
import { FindingsList } from './components/FindingsList';
import { HistoryTab } from './components/HistoryTab';
import { LimitationsCard } from './components/LimitationsCard';
import { PartnerShowcase } from './components/PartnerShowcase';
import { ProvenanceBadge } from './components/ProvenanceBadge';
import { ScoreGauge } from './components/ScoreGauge';
import { SettingsTab } from './components/SettingsTab';

type TabKey = 'inspect' | 'details' | 'ai' | 'history' | 'org' | 'settings';

export function App() {
  const [activeTab, setActiveTab] = useState<TabKey>('inspect');
  const [settings, setSettings] = useState<ExtensionSettings>(DEFAULT_SETTINGS);
  const [auth, setAuth] = useState<AuthSession | null>(null);
  const [history, setHistory] = useState<LocalHistoryEntry[]>([]);

  const [siteInfo, setSiteInfo] = useState<{
    domain: string;
    protocol: string;
    isHttps: boolean;
  } | null>(null);
  const [observed, setObserved] = useState<BrowserObservedInfo | null>(null);

  const [activeTabId, setActiveTabId] = useState<number | null>(null);
  const [scanResult, setScanResult] = useState<TlsScanResponse | null>(null);
  const [scanDiff, setScanDiff] = useState<ScanDiffSummary | null>(null);
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [confirmAuth, setConfirmAuth] = useState(false);
  const [submitNotice, setSubmitNotice] = useState<string | null>(null);

  const dict = getDict(settings.language);

  useEffect(() => {
    document.documentElement.classList.toggle('theme-light', settings.theme === 'light');
  }, [settings.theme]);

  useEffect(() => {
    void (async () => {
      const [s, a, h] = await Promise.all([
        loadSettings(),
        loadAuthSession(),
        loadLocalHistory(),
      ]);
      setSettings(s);
      setAuth(a);
      setHistory(h);

      if (typeof chrome !== 'undefined' && chrome.tabs?.query) {
        const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
        const tab = tabs[0];
        const parsed = extractInspectableDomain(tab?.url);
        setSiteInfo(parsed);
        if (parsed?.domain) {
          const cachedScan = await loadLastScanForDomain(parsed.domain);
          if (cachedScan) {
            setScanResult(cachedScan);
          }
        }
        if (tab?.id !== undefined) {
          setActiveTabId(tab.id);
          const obs = await loadTabObservation(tab.id);
          setObserved(obs);
        }
      }
    })();
  }, []);

  async function executeScan(authorizedSubmission = false) {
    if (!siteInfo) return;
    setScanning(true);
    setScanError(null);
    setSubmitNotice(null);

    try {
      const result = await runTlsScan(
        settings.apiBaseUrl,
        {
          domain: siteInfo.domain,
          port: 443,
          authorized_submission: authorizedSubmission,
          authorization_confirmed: authorizedSubmission ? confirmAuth : false,
        },
        auth?.accessToken
      );
      setScanResult(result);
      setScanDiff(computeScanDiff(result, history));
      await saveLastScanForDomain(result);

      // Update live Chrome toolbar badge for the active tab
      if (typeof chrome !== 'undefined' && chrome.action && activeTabId !== null) {
        const isPqc = result.pqc_key_establishment === 'detected';
        const score = result.readiness.overall_score;
        const badgeText = isPqc ? 'PQC' : String(score);
        const badgeColor = isPqc ? '#10B981' : score >= 55 ? '#F59E0B' : '#EF4444';
        void chrome.action.setBadgeText({ tabId: activeTabId, text: badgeText });
        void chrome.action.setBadgeBackgroundColor({ tabId: activeTabId, color: badgeColor });
      }

      const entry: LocalHistoryEntry = {
        id: result.scan_id,
        domain: result.domain,
        scannedAt: result.scanned_at,
        tlsVersion: result.tls_version.value,
        keyExchangeGroup: result.key_exchange_group.value,
        pqcKeyEstablishment: result.pqc_key_establishment,
        pqcDigitalSignature: result.pqc_digital_signature,
        readinessScore: result.readiness.overall_score,
        confidence: result.readiness.confidence,
        authorizedSubmission: result.authorized_submission,
      };
      const updatedHistory = await appendLocalHistory(entry);
      setHistory(updatedHistory);
      if (authorizedSubmission) {
        setSubmitNotice(dict.inspect.submittedSuccess);
      }
    } catch (err) {
      if (err instanceof TypeError) {
        setScanError(dict.inspect.backendOffline);
      } else {
        setScanError(err instanceof Error ? err.message : dict.inspect.backendOffline);
      }
    } finally {
      setScanning(false);
    }
  }

  async function handleSaveSettings(next: ExtensionSettings) {
    setSettings(next);
    await saveSettings(next);
  }

  async function handleAuthChange(session: AuthSession | null) {
    setAuth(session);
    await saveAuthSession(session);
  }

  async function handleClearHistory() {
    await clearLocalHistory();
    setHistory([]);
  }

  const navItems: Array<{ key: TabKey; label: string; icon: typeof Shield }> = [
    { key: 'inspect', label: dict.tabs.inspect, icon: Shield },
    { key: 'details', label: dict.tabs.details, icon: FileKey2 },
    { key: 'ai', label: dict.tabs.ai, icon: Sparkles },
    { key: 'history', label: dict.tabs.history, icon: Clock },
    { key: 'org', label: dict.tabs.org, icon: Building2 },
    { key: 'settings', label: dict.tabs.settings, icon: Settings },
  ];

  return (
    <div className="min-h-[560px] flex flex-col">
      {/* Header */}
      <header className="px-4 py-3 border-b border-[var(--qs-border)] flex items-center justify-between">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="w-8 h-8 rounded-lg bg-sky-500/15 border border-sky-500/35 flex items-center justify-center shrink-0">
            <ShieldCheck className="w-5 h-5 text-sky-400" />
          </div>
          <div className="min-w-0">
            <h1 className="text-sm font-bold leading-tight truncate">{dict.appName}</h1>
            <p className="text-[10px] qs-muted truncate">{dict.appSubtitle}</p>
          </div>
        </div>
        <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-sky-500/15 text-sky-400 border border-sky-500/30 whitespace-nowrap shrink-0">
          v1.2
        </span>
      </header>

      {/* Navigation Tabs */}
      <nav className="grid grid-cols-6 border-b border-[var(--qs-border)] px-1.5 pt-1.5 gap-0.5">
        {navItems.map(({ key, label, icon: Icon }) => (
          <button
            key={key}
            type="button"
            onClick={() => setActiveTab(key)}
            className={`pb-2 pt-1 text-[10px] font-medium flex flex-col items-center gap-0.5 border-b-2 transition-colors cursor-pointer ${
              activeTab === key
                ? 'border-sky-400 text-sky-400'
                : 'border-transparent qs-muted hover:opacity-80'
            }`}
          >
            <Icon className="w-3.5 h-3.5" />
            <span className="truncate max-w-full px-0.5">{label}</span>
          </button>
        ))}
      </nav>

      {/* Content */}
      <main className="flex-1 p-3.5 space-y-3 overflow-y-auto max-h-[465px]">
        {activeTab === 'inspect' && (
          <>
            {!siteInfo ? (
              <div className="qs-card rounded-xl p-4 text-xs qs-muted text-center">
                {dict.inspect.noInspectableTab}
              </div>
            ) : (
              <>
                {/* Active Website Card */}
                <div className="qs-card rounded-xl p-3 space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="text-[10px] uppercase tracking-wide qs-muted">
                        {dict.inspect.currentSite}
                      </div>
                      <div className="text-sm font-bold truncate font-mono">{siteInfo.domain}</div>
                    </div>
                    <ProvenanceBadge provenance="observed" dict={dict} />
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                    <span
                      className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full border ${
                        siteInfo.isHttps
                          ? 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30'
                          : 'bg-rose-500/15 text-rose-400 border-rose-500/30'
                      }`}
                    >
                      {siteInfo.isHttps ? (
                        <Lock className="w-3 h-3" />
                      ) : (
                        <ShieldAlert className="w-3 h-3" />
                      )}
                      {siteInfo.isHttps ? dict.inspect.httpsConnection : dict.inspect.httpInsecure}
                    </span>

                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full qs-card-alt qs-muted">
                      {!settings.headerInspectionConsent
                        ? dict.inspect.hstsNotObserved
                        : observed?.hsts
                          ? dict.inspect.hstsPresent
                          : dict.inspect.hstsMissing}
                    </span>
                  </div>

                  <button
                    type="button"
                    disabled={scanning}
                    onClick={() => executeScan(false)}
                    className="w-full py-2 px-3 rounded-lg bg-sky-500 hover:bg-sky-400 text-white text-xs font-semibold flex items-center justify-center gap-1.5 cursor-pointer disabled:opacity-60"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${scanning ? 'animate-spin' : ''}`} />
                    {scanning
                      ? dict.inspect.scanning
                      : scanResult
                        ? dict.inspect.rescan
                        : dict.inspect.runBackendScan}
                  </button>
                </div>

                {scanError && (
                  <div className="rounded-xl p-3 bg-rose-500/15 border border-rose-500/35 text-rose-300 text-xs flex items-start gap-2">
                    <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                    <span>{scanError}</span>
                  </div>
                )}

                {scanResult && (
                  <>
                    <ScoreGauge
                      score={scanResult.readiness.overall_score}
                      confidence={scanResult.readiness.confidence}
                      dict={dict}
                    />

                    {/* Scan Diff Banner vs Previous Scan */}
                    {scanDiff && (
                      <div className="qs-card-alt rounded-xl px-2.5 py-2 text-[11px] flex items-center justify-between gap-2">
                        <div className="flex items-center gap-1.5 min-w-0">
                          <GitCompare className="w-3.5 h-3.5 text-sky-400 shrink-0" />
                          <span className="truncate">
                            Diff:{' '}
                            <strong
                              className={
                                scanDiff.scoreDelta > 0
                                  ? 'text-emerald-400'
                                  : scanDiff.scoreDelta < 0
                                    ? 'text-rose-400'
                                    : 'qs-muted'
                              }
                            >
                              {scanDiff.scoreDelta > 0
                                ? `+${scanDiff.scoreDelta}`
                                : scanDiff.scoreDelta === 0
                                  ? '0'
                                  : scanDiff.scoreDelta}
                            </strong>
                            {scanDiff.kexChanged && (
                              <span className="qs-muted font-mono">
                                {' '}
                                · {scanDiff.previousKex ?? '?'} → {scanDiff.currentKex ?? '?'}
                              </span>
                            )}
                          </span>
                        </div>
                        <span className="text-[9px] qs-muted whitespace-nowrap shrink-0">
                          {new Date(scanDiff.previousScannedAt).toLocaleDateString()}
                        </span>
                      </div>
                    )}

                    {/* Quick Actions: AI Advisor + PDF/JSON/CBOM Export */}
                    <div className="grid grid-cols-4 gap-1.5">
                      <button
                        type="button"
                        onClick={() => setActiveTab('ai')}
                        className="py-1.5 px-1.5 rounded-lg bg-sky-500/15 border border-sky-500/35 text-sky-400 hover:bg-sky-500/25 text-[10px] font-medium inline-flex items-center justify-center gap-1 cursor-pointer"
                      >
                        <Sparkles className="w-3 h-3 shrink-0" />
                        AI
                      </button>
                      <button
                        type="button"
                        onClick={() => openPrintablePdfReport(scanResult)}
                        className="py-1.5 px-1.5 rounded-lg qs-card hover:border-sky-400/60 text-[10px] font-medium inline-flex items-center justify-center gap-1 cursor-pointer"
                      >
                        <FileText className="w-3 h-3 text-sky-400 shrink-0" />
                        PDF
                      </button>
                      <button
                        type="button"
                        onClick={() => exportScanAsCbom(scanResult)}
                        className="py-1.5 px-1.5 rounded-lg qs-card hover:border-sky-400/60 text-[10px] font-medium inline-flex items-center justify-center gap-1 cursor-pointer"
                        title="CycloneDX 1.6 CBOM"
                      >
                        <Download className="w-3 h-3 text-emerald-400 shrink-0" />
                        CBOM
                      </button>
                      <button
                        type="button"
                        onClick={() => exportScanAsJson(scanResult)}
                        className="py-1.5 px-1.5 rounded-lg qs-card hover:border-sky-400/60 text-[10px] font-medium inline-flex items-center justify-center gap-1 cursor-pointer"
                      >
                        <Download className="w-3 h-3 text-sky-400 shrink-0" />
                        JSON
                      </button>
                    </div>

                    {/* Key Metrics Grid (full untruncated labels + clean badges) */}
                    <div className="grid grid-cols-2 gap-2">
                      <div className="qs-card rounded-xl p-2.5 space-y-1">
                        <div className="text-[10px] qs-muted leading-tight">
                          {dict.inspect.tlsVersion}
                        </div>
                        <div className="text-xs font-bold font-mono">
                          {scanResult.tls_version.value ?? '—'}
                        </div>
                        <div>
                          <ProvenanceBadge provenance={scanResult.tls_version.provenance} dict={dict} />
                        </div>
                      </div>

                      <div className="qs-card rounded-xl p-2.5 space-y-1">
                        <div className="text-[10px] qs-muted leading-tight">
                          {dict.inspect.keyExchange}
                        </div>
                        <div className="text-xs font-bold font-mono break-all">
                          {scanResult.key_exchange_group.value ?? '—'}
                        </div>
                        <div>
                          <ProvenanceBadge
                            provenance={scanResult.key_exchange_group.provenance}
                            dict={dict}
                          />
                        </div>
                      </div>

                      <div className="qs-card rounded-xl p-2.5 space-y-1">
                        <div className="text-[10px] qs-muted leading-tight">
                          {dict.inspect.pqcKeyExchange}
                        </div>
                        <div
                          className={`text-xs font-bold ${
                            scanResult.pqc_key_establishment === 'detected'
                              ? 'text-emerald-400'
                              : scanResult.pqc_key_establishment === 'not_detected'
                                ? 'text-amber-400'
                                : 'qs-muted'
                          }`}
                        >
                          {dict.pqcStatus[scanResult.pqc_key_establishment]}
                        </div>
                        <div>
                          <ProvenanceBadge
                            provenance={scanResult.pqc_key_establishment_provenance}
                            dict={dict}
                          />
                        </div>
                      </div>

                      <div className="qs-card rounded-xl p-2.5 space-y-1">
                        <div className="text-[10px] qs-muted leading-tight">
                          {dict.inspect.pqcSignature}
                        </div>
                        <div
                          className={`text-xs font-bold ${
                            scanResult.pqc_digital_signature === 'detected'
                              ? 'text-emerald-400'
                              : 'text-amber-400'
                          }`}
                        >
                          {dict.pqcStatus[scanResult.pqc_digital_signature]}
                        </div>
                        <div>
                          <ProvenanceBadge
                            provenance={scanResult.pqc_digital_signature_provenance}
                            dict={dict}
                          />
                        </div>
                      </div>
                    </div>

                    {/* KEX vs Auth Distinction */}
                    <div className="qs-card rounded-xl p-2.5 space-y-1">
                      <div className="text-[11px] font-semibold text-sky-400">
                        {dict.inspect.kexVsAuthTitle}
                      </div>
                      <p className="text-[11px] qs-muted leading-snug">
                        {scanResult.pqc_auth_vs_kex_note}
                      </p>
                    </div>

                    {/* HNDL Note */}
                    <div className="qs-card rounded-xl p-2.5 space-y-1">
                      <div className="text-[11px] font-semibold text-amber-400">
                        {dict.inspect.hndlTitle}
                      </div>
                      <p className="text-[11px] qs-muted leading-snug">
                        {scanResult.readiness.hndl_risk_note}
                      </p>
                    </div>

                    {/* Triggered Alerts */}
                    {scanResult.triggered_alerts.length > 0 && (
                      <div className="rounded-xl p-2.5 bg-amber-500/15 border border-amber-500/35 space-y-1">
                        {scanResult.triggered_alerts.map((al, idx) => (
                          <div key={idx} className="text-[11px] text-amber-300 flex gap-1.5">
                            <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                            <span>{al.message}</span>
                          </div>
                        ))}
                      </div>
                    )}

                    {/* Submit Authorized Assessment to SaaS */}
                    <div className="qs-card rounded-xl p-2.5 space-y-2">
                      {auth ? (
                        <>
                          <label className="flex items-start gap-2 text-[11px] qs-muted cursor-pointer">
                            <input
                              type="checkbox"
                              checked={confirmAuth}
                              onChange={(e) => setConfirmAuth(e.target.checked)}
                              className="mt-0.5"
                            />
                            <span>{dict.inspect.confirmAuthCheckbox}</span>
                          </label>
                          <button
                            type="button"
                            disabled={!confirmAuth || scanning}
                            onClick={() => executeScan(true)}
                            className="w-full py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold cursor-pointer disabled:opacity-40"
                          >
                            {dict.inspect.submitAuthorized}
                          </button>
                          {submitNotice && (
                            <div className="text-[11px] text-emerald-400 flex items-center gap-1">
                              <CheckCircle2 className="w-3.5 h-3.5" />
                              {submitNotice}
                            </div>
                          )}
                        </>
                      ) : (
                        <p className="text-[11px] qs-muted">{dict.inspect.loginRequiredForSubmit}</p>
                      )}
                    </div>

                    <FindingsList findings={scanResult.readiness.findings} dict={dict} />
                  </>
                )}

                <PartnerShowcase apiBaseUrl={settings.apiBaseUrl} dict={dict} />

                <LimitationsCard
                  dict={dict}
                  extraLimitations={scanResult?.readiness.limitations}
                />
              </>
            )}
          </>
        )}

        {activeTab === 'details' && (
          <>
            {!scanResult ? (
              <div className="qs-card rounded-xl p-5 text-center text-xs qs-muted">
                {dict.details.noScanYet}
              </div>
            ) : (
              <div className="space-y-3">
                <div className="qs-card rounded-xl p-3 space-y-1.5 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-sky-400">{dict.details.certificateTitle}</span>
                    <ProvenanceBadge provenance={scanResult.certificate.provenance} dict={dict} />
                  </div>
                  <div className="grid grid-cols-2 gap-y-1 text-[11px]">
                    <span className="qs-muted">{dict.details.subject}</span>
                    <span className="font-mono truncate">{scanResult.certificate.subject_cn ?? '—'}</span>
                    <span className="qs-muted">{dict.details.issuer}</span>
                    <span className="truncate">
                      {scanResult.certificate.issuer_org || scanResult.certificate.issuer_cn || '—'}
                    </span>
                    <span className="qs-muted">{dict.details.signatureAlg}</span>
                    <span className="font-mono truncate">
                      {scanResult.certificate.signature_algorithm ?? '—'}
                    </span>
                    <span className="qs-muted">{dict.details.publicKey}</span>
                    <span className="font-mono">
                      {scanResult.certificate.public_key_algorithm ?? '—'}
                      {scanResult.certificate.public_key_bits
                        ? ` (${scanResult.certificate.public_key_bits}b)`
                        : ''}
                    </span>
                    <span className="qs-muted">{dict.details.validUntil}</span>
                    <span>
                      {scanResult.certificate.days_until_expiry !== null &&
                      scanResult.certificate.days_until_expiry !== undefined
                        ? `${scanResult.certificate.days_until_expiry} ${dict.inspect.daysLeft}`
                        : '—'}
                    </span>
                    <span className="qs-muted">{dict.details.sans}</span>
                    <span>{scanResult.certificate.san_count}</span>
                  </div>
                </div>

                <div className="qs-card rounded-xl p-3 space-y-1.5 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-sky-400">{dict.details.probeTitle}</span>
                    <ProvenanceBadge provenance={scanResult.pqc_probe.provenance} dict={dict} />
                  </div>
                  <div className="grid grid-cols-2 gap-y-1 text-[11px]">
                    <span className="qs-muted">{dict.details.selectedGroup}</span>
                    <span className="font-mono">
                      {scanResult.pqc_probe.selected_group_name
                        ? `${scanResult.pqc_probe.selected_group_name} (${scanResult.pqc_probe.selected_group_id})`
                        : '—'}
                    </span>
                    <span className="qs-muted">{dict.inspect.cipherSuite}</span>
                    <span className="font-mono truncate">
                      {scanResult.cipher_suite.value ?? '—'}
                    </span>
                    <span className="qs-muted">{dict.details.hrrUsed}</span>
                    <span>
                      {scanResult.pqc_probe.is_hello_retry_request
                        ? dict.details.yes
                        : dict.details.no}
                    </span>
                  </div>
                  <div className="text-[10px] qs-muted pt-1">
                    {dict.details.offeredGroups}:{' '}
                    <span className="font-mono">{scanResult.pqc_probe.offered_groups.join(', ')}</span>
                  </div>
                  <div className="grid grid-cols-2 gap-y-1 text-[11px] pt-1 border-t border-[var(--qs-border)]">
                    <span className="qs-muted">Legacy TLS (1.0/1.1)</span>
                    <span
                      className={
                        (scanResult.legacy_tls_versions?.length ?? 0) > 0
                          ? 'text-rose-400 font-semibold'
                          : 'text-emerald-400'
                      }
                    >
                      {(scanResult.legacy_tls_versions?.length ?? 0) > 0
                        ? scanResult.legacy_tls_versions!.join(', ')
                        : 'Disabled'}
                    </span>
                    <span className="qs-muted">DNS CAA</span>
                    <span className="font-mono truncate">
                      {scanResult.dns_caa?.present
                        ? `Present (${scanResult.dns_caa.records.length})`
                        : scanResult.dns_caa?.provenance === 'backend_verified'
                          ? 'Missing'
                          : 'Unknown'}
                    </span>
                  </div>
                </div>

                <div className="qs-card rounded-xl p-3 space-y-2">
                  <div className="text-xs font-semibold text-sky-400">
                    {dict.details.categoryScores}
                  </div>
                  {Object.entries(scanResult.readiness.category_scores).map(([k, val]) => (
                    <div key={k} className="space-y-0.5">
                      <div className="flex justify-between text-[11px]">
                        <span className="qs-muted capitalize">{k.replace(/_/g, ' ')}</span>
                        <span className="font-mono font-semibold">{val}/100</span>
                      </div>
                      <div className="h-1.5 rounded-full bg-slate-700/40 overflow-hidden">
                        <div
                          className={`h-full rounded-full ${
                            val >= 80
                              ? 'bg-emerald-400'
                              : val >= 50
                                ? 'bg-amber-400'
                                : 'bg-rose-400'
                          }`}
                          style={{ width: `${val}%` }}
                        />
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </>
        )}

        {activeTab === 'ai' && (
          <AiAdvisorTab
            scanResult={scanResult}
            observed={observed}
            aiConfig={settings.ai}
            language={settings.language}
            dict={dict}
            onOpenSettings={() => setActiveTab('settings')}
            onSaveAiConfig={async (nextAi) => {
              await handleSaveSettings({ ...settings, ai: nextAi });
            }}
          />
        )}

        {activeTab === 'history' && (
          <HistoryTab items={history} dict={dict} onClear={handleClearHistory} />
        )}

        {activeTab === 'org' && (
          <AuthOrgTab
            apiBaseUrl={settings.apiBaseUrl}
            currentDomain={siteInfo?.domain ?? null}
            auth={auth}
            dict={dict}
            onAuthChange={handleAuthChange}
          />
        )}

        {activeTab === 'settings' && (
          <SettingsTab settings={settings} dict={dict} onSave={handleSaveSettings} />
        )}
      </main>
    </div>
  );
}
