import { StrictMode, useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import {
  Download,
  FileText,
  Layers,
  Play,
  Settings,
  ShieldCheck,
} from 'lucide-react';
import '../styles/global.css';
import { getDict } from '../i18n';
import { runBatchTlsScan } from '../services/api';
import { exportScanAsCbom } from '../services/cbom';
import { exportBatchAsCsv, openPrintablePdfReport } from '../services/report';
import {
  DEFAULT_SETTINGS,
  loadAuthSession,
  loadSettings,
  saveSettings,
} from '../services/storage';
import { SettingsTab } from '../popup/components/SettingsTab';
import type { AuthSession, BatchScanResponse, ExtensionSettings } from '../types';

function OptionsApp() {
  const [tab, setTab] = useState<'batch' | 'settings'>('batch');
  const [settings, setSettings] = useState<ExtensionSettings>(DEFAULT_SETTINGS);
  const [auth, setAuth] = useState<AuthSession | null>(null);
  const [domainInput, setDomainInput] = useState('cloudflare.com\ngoogle.com\ngithub.com');
  const [batchResult, setBatchResult] = useState<BatchScanResponse | null>(null);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const dict = getDict(settings.language);
  const c = dict.console;

  useEffect(() => {
    void Promise.all([loadSettings(), loadAuthSession()]).then(([s, a]) => {
      setSettings(s);
      setAuth(a);
    });
  }, []);

  useEffect(() => {
    document.documentElement.classList.toggle('theme-light', settings.theme === 'light');
  }, [settings.theme]);

  async function handleSave(next: ExtensionSettings) {
    setSettings(next);
    await saveSettings(next);
  }

  async function handleRunBatch() {
    const domains = domainInput
      .split(/[\n,;]+/)
      .map((d) => d.trim())
      .filter(Boolean)
      .slice(0, 20);
    if (domains.length === 0) return;

    setRunning(true);
    setError(null);
    try {
      const res = await runBatchTlsScan(
        settings.apiBaseUrl,
        { domains, port: 443 },
        auth?.accessToken
      );
      setBatchResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : dict.inspect.backendOffline);
    } finally {
      setRunning(false);
    }
  }

  return (
    <div className="max-w-5xl mx-auto p-6 space-y-5">
      <header className="flex items-center justify-between gap-4 border-b border-[var(--qs-border)] pb-4 flex-wrap">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-sky-500/15 border border-sky-500/35 flex items-center justify-center">
            <ShieldCheck className="w-6 h-6 text-sky-400" />
          </div>
          <div>
            <h1 className="text-lg font-bold">
              {dict.appName} — {c.subtitle}
            </h1>
            <p className="text-xs qs-muted">{dict.appSubtitle} · v1.2</p>
          </div>
        </div>

        <div className="flex gap-2">
          <button
            type="button"
            onClick={() => setTab('batch')}
            className={`px-3.5 py-2 rounded-lg text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer ${
              tab === 'batch' ? 'bg-sky-500 text-white' : 'qs-card qs-muted'
            }`}
          >
            <Layers className="w-4 h-4" />
            {c.batchTab}
          </button>
          <button
            type="button"
            onClick={() => setTab('settings')}
            className={`px-3.5 py-2 rounded-lg text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer ${
              tab === 'settings' ? 'bg-sky-500 text-white' : 'qs-card qs-muted'
            }`}
          >
            <Settings className="w-4 h-4" />
            {dict.tabs.settings}
          </button>
        </div>
      </header>

      {tab === 'batch' ? (
        <div className="space-y-4">
          <div className="qs-card rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold">{c.batchTitle}</h2>
                <p className="text-xs qs-muted">{c.batchDesc}</p>
              </div>
              <div className="flex gap-2 shrink-0">
                {batchResult && (
                  <button
                    type="button"
                    onClick={() => exportBatchAsCsv(batchResult.items)}
                    className="px-3 py-2 rounded-lg qs-card-alt hover:border-sky-400 text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5 text-emerald-400" />
                    {c.exportCsv}
                  </button>
                )}
                <button
                  type="button"
                  disabled={running}
                  onClick={() => void handleRunBatch()}
                  className="px-4 py-2 rounded-lg bg-sky-500 hover:bg-sky-400 text-white text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                >
                  <Play className="w-3.5 h-3.5" />
                  {running ? c.scanning : c.runBatch}
                </button>
              </div>
            </div>

            <textarea
              rows={4}
              value={domainInput}
              onChange={(e) => setDomainInput(e.target.value)}
              placeholder="ornek.com&#10;api.ornek.com&#10;cloudflare.com"
              className="w-full p-3 text-xs font-mono rounded-lg qs-card-alt outline-none"
            />
            {error && <div className="text-xs text-rose-400">{error}</div>}
          </div>

          {batchResult && (
            <div className="qs-card rounded-xl overflow-hidden">
              <div className="px-4 py-2.5 border-b border-[var(--qs-border)] flex items-center justify-between text-xs">
                <span className="font-semibold">
                  {c.resultsSummary}: {batchResult.succeeded} {c.succeeded} / {batchResult.failed}{' '}
                  {c.failed} ({c.total} {batchResult.total})
                </span>
                <span className="qs-muted">{c.verifiedNote}</span>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="qs-card-alt text-[11px] uppercase qs-muted">
                    <tr>
                      <th className="px-3 py-2">{c.colDomain}</th>
                      <th className="px-3 py-2">{c.colScore}</th>
                      <th className="px-3 py-2">{c.colTls}</th>
                      <th className="px-3 py-2">{c.colKex}</th>
                      <th className="px-3 py-2">{c.colPqc}</th>
                      <th className="px-3 py-2">{c.colCertDays}</th>
                      <th className="px-3 py-2">{c.colLegacy}</th>
                      <th className="px-3 py-2">{c.colCaa}</th>
                      <th className="px-3 py-2 text-right">{c.colReports}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--qs-border)]">
                    {batchResult.items.map((item) => {
                      const r = item.result;
                      return (
                        <tr key={item.domain} className="hover:bg-white/5">
                          <td className="px-3 py-2.5 font-mono font-semibold">{item.domain}</td>
                          <td className="px-3 py-2.5">
                            {r ? (
                              <span
                                className={`font-bold ${
                                  r.readiness.overall_score >= 80
                                    ? 'text-emerald-400'
                                    : r.readiness.overall_score >= 55
                                      ? 'text-amber-400'
                                      : 'text-rose-400'
                                }`}
                              >
                                {r.readiness.overall_score}/100
                              </span>
                            ) : (
                              <span className="text-rose-400">{item.status}</span>
                            )}
                          </td>
                          <td className="px-3 py-2.5 font-mono">{r?.tls_version.value ?? '—'}</td>
                          <td className="px-3 py-2.5 font-mono">
                            {r?.key_exchange_group.value ?? '—'}
                          </td>
                          <td className="px-3 py-2.5">
                            {r ? (
                              <span
                                className={
                                  r.pqc_key_establishment === 'detected'
                                    ? 'text-emerald-400 font-semibold'
                                    : 'text-amber-400'
                                }
                              >
                                {dict.pqcStatus[r.pqc_key_establishment]}
                              </span>
                            ) : (
                              <span className="qs-muted text-[11px]">{item.error}</span>
                            )}
                          </td>
                          <td className="px-3 py-2.5">
                            {r?.certificate.days_until_expiry ?? '—'}
                          </td>
                          <td className="px-3 py-2.5">
                            {r ? (
                              (r.legacy_tls_versions?.length ?? 0) > 0 ? (
                                <span className="text-rose-400">
                                  {r.legacy_tls_versions!.join(', ')}
                                </span>
                              ) : (
                                <span className="text-emerald-400">{c.none}</span>
                              )
                            ) : (
                              '—'
                            )}
                          </td>
                          <td className="px-3 py-2.5">
                            {r?.dns_caa?.present
                              ? c.present
                              : r?.dns_caa?.provenance === 'backend_verified'
                                ? c.missing
                                : c.unknown}
                          </td>
                          <td className="px-3 py-2.5 text-right space-x-1.5 whitespace-nowrap">
                            {r && (
                              <>
                                <button
                                  type="button"
                                  onClick={() => openPrintablePdfReport(r)}
                                  className="px-2 py-1 rounded qs-card-alt hover:border-sky-400 text-[10px] inline-flex items-center gap-1 cursor-pointer"
                                >
                                  <FileText className="w-3 h-3 text-sky-400" />
                                  PDF
                                </button>
                                <button
                                  type="button"
                                  onClick={() => exportScanAsCbom(r)}
                                  className="px-2 py-1 rounded qs-card-alt hover:border-sky-400 text-[10px] inline-flex items-center gap-1 cursor-pointer"
                                >
                                  <Download className="w-3 h-3 text-emerald-400" />
                                  CBOM
                                </button>
                              </>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      ) : (
        <div className="max-w-lg">
          <SettingsTab settings={settings} dict={dict} onSave={handleSave} />
        </div>
      )}
    </div>
  );
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <OptionsApp />
  </StrictMode>
);
