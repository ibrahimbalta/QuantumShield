import { useEffect, useState } from 'react';
import { Bell, Building2, Check, LogOut, Plus, Trash2 } from 'lucide-react';
import type { TranslationDict } from '../../i18n/tr';
import {
  acknowledgeAlert,
  addAuthorizedDomain,
  deleteAuthorizedDomain,
  listAlerts,
  listAuthorizedDomains,
  loginUser,
  registerOrganization,
} from '../../services/api';
import type { AuthSession, AuthorizedDomainItem, ScanAlertItem } from '../../types';

interface Props {
  apiBaseUrl: string;
  currentDomain: string | null;
  auth: AuthSession | null;
  dict: TranslationDict;
  onAuthChange: (session: AuthSession | null) => void;
}

export function AuthOrgTab({ apiBaseUrl, currentDomain, auth, dict, onAuthChange }: Props) {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [fullName, setFullName] = useState('');
  const [orgName, setOrgName] = useState('');
  const [country, setCountry] = useState('TR');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const [domains, setDomains] = useState<AuthorizedDomainItem[]>([]);
  const [alerts, setAlerts] = useState<ScanAlertItem[]>([]);
  const [newDomain, setNewDomain] = useState(currentDomain ?? '');
  const [confirmDomainAuth, setConfirmDomainAuth] = useState(false);

  useEffect(() => {
    if (currentDomain && !newDomain) setNewDomain(currentDomain);
  }, [currentDomain, newDomain]);

  useEffect(() => {
    if (!auth) return;
    void (async () => {
      try {
        const [d, a] = await Promise.all([
          listAuthorizedDomains(apiBaseUrl, auth.accessToken),
          listAlerts(apiBaseUrl, auth.accessToken),
        ]);
        setDomains(d);
        setAlerts(a);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to load organization data');
      }
    })();
  }, [auth, apiBaseUrl]);

  async function handleAuthSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const session =
        mode === 'login'
          ? await loginUser(apiBaseUrl, { email, password })
          : await registerOrganization(apiBaseUrl, {
              email,
              password,
              full_name: fullName,
              organization_name: orgName,
              country,
            });
      onAuthChange(session);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed');
    } finally {
      setLoading(false);
    }
  }

  async function handleAddDomain(e: React.FormEvent) {
    e.preventDefault();
    if (!auth || !newDomain.trim() || !confirmDomainAuth) return;
    setError(null);
    try {
      const created = await addAuthorizedDomain(apiBaseUrl, auth.accessToken, {
        domain: newDomain.trim(),
        authorization_confirmed: true,
        criticality: 'high',
        alert_on_no_pqc: true,
        alert_cert_expiry_days: 30,
        alert_on_tls_below_13: true,
      });
      setDomains((prev) => [created, ...prev.filter((d) => d.id !== created.id)]);
      setNewDomain('');
      setConfirmDomainAuth(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to add domain');
    }
  }

  async function handleRemoveDomain(id: string) {
    if (!auth) return;
    try {
      await deleteAuthorizedDomain(apiBaseUrl, auth.accessToken, id);
      setDomains((prev) => prev.filter((d) => d.id !== id));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to remove domain');
    }
  }

  async function handleAckAlert(id: string) {
    if (!auth) return;
    try {
      const updated = await acknowledgeAlert(apiBaseUrl, auth.accessToken, id);
      setAlerts((prev) => prev.map((a) => (a.id === id ? updated : a)));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to acknowledge alert');
    }
  }

  if (!auth) {
    return (
      <div className="space-y-3">
        <div className="flex gap-1 qs-card p-1 rounded-xl">
          <button
            type="button"
            onClick={() => setMode('login')}
            className={`flex-1 py-1.5 text-xs font-medium rounded-lg cursor-pointer ${
              mode === 'login' ? 'bg-sky-500 text-white' : 'qs-muted'
            }`}
          >
            {dict.org.login}
          </button>
          <button
            type="button"
            onClick={() => setMode('register')}
            className={`flex-1 py-1.5 text-xs font-medium rounded-lg cursor-pointer ${
              mode === 'register' ? 'bg-sky-500 text-white' : 'qs-muted'
            }`}
          >
            {dict.org.register}
          </button>
        </div>

        <form onSubmit={handleAuthSubmit} className="qs-card rounded-xl p-3 space-y-2.5">
          {mode === 'register' && (
            <>
              <input
                type="text"
                required
                placeholder={dict.org.fullName}
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                className="w-full px-2.5 py-1.5 text-xs rounded-lg qs-card-alt outline-none"
              />
              <input
                type="text"
                required
                placeholder={dict.org.orgName}
                value={orgName}
                onChange={(e) => setOrgName(e.target.value)}
                className="w-full px-2.5 py-1.5 text-xs rounded-lg qs-card-alt outline-none"
              />
              <input
                type="text"
                required
                maxLength={10}
                placeholder={dict.org.country}
                value={country}
                onChange={(e) => setCountry(e.target.value)}
                className="w-full px-2.5 py-1.5 text-xs rounded-lg qs-card-alt outline-none"
              />
            </>
          )}
          <input
            type="email"
            required
            placeholder={dict.org.email}
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="w-full px-2.5 py-1.5 text-xs rounded-lg qs-card-alt outline-none"
          />
          <input
            type="password"
            required
            minLength={8}
            placeholder={dict.org.password}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="w-full px-2.5 py-1.5 text-xs rounded-lg qs-card-alt outline-none"
          />
          {error && <div className="text-[11px] text-rose-400">{error}</div>}
          <button
            type="submit"
            disabled={loading}
            className="w-full py-2 rounded-lg bg-sky-500 hover:bg-sky-400 text-white text-xs font-semibold cursor-pointer disabled:opacity-50"
          >
            {mode === 'login' ? dict.org.login : dict.org.register}
          </button>
        </form>
      </div>
    );
  }

  return (
    <div className="space-y-3">
      <div className="qs-card rounded-xl p-3 flex items-center justify-between gap-2">
        <div className="min-w-0">
          <div className="flex items-center gap-1.5 text-xs font-semibold">
            <Building2 className="w-3.5 h-3.5 text-sky-400 shrink-0" />
            <span className="truncate">{auth.organization.name}</span>
          </div>
          <div className="text-[11px] qs-muted truncate">
            {auth.user.email} · {auth.role}
          </div>
        </div>
        <button
          type="button"
          onClick={() => onAuthChange(null)}
          className="text-[11px] text-rose-400 hover:text-rose-300 inline-flex items-center gap-1 cursor-pointer shrink-0"
        >
          <LogOut className="w-3.5 h-3.5" />
          {dict.org.logout}
        </button>
      </div>

      {error && <div className="text-[11px] text-rose-400 px-1">{error}</div>}

      <form onSubmit={handleAddDomain} className="qs-card rounded-xl p-3 space-y-2">
        <div className="text-xs font-semibold">{dict.org.authorizedDomains}</div>
        <div className="flex gap-1.5">
          <input
            type="text"
            required
            placeholder={dict.org.domainPlaceholder}
            value={newDomain}
            onChange={(e) => setNewDomain(e.target.value)}
            className="flex-1 px-2.5 py-1.5 text-xs rounded-lg qs-card-alt outline-none"
          />
          <button
            type="submit"
            disabled={!confirmDomainAuth || !newDomain.trim()}
            className="px-2.5 py-1.5 rounded-lg bg-sky-500 hover:bg-sky-400 text-white text-xs font-medium inline-flex items-center gap-1 cursor-pointer disabled:opacity-40"
          >
            <Plus className="w-3.5 h-3.5" />
          </button>
        </div>
        <label className="flex items-start gap-2 text-[11px] qs-muted cursor-pointer">
          <input
            type="checkbox"
            checked={confirmDomainAuth}
            onChange={(e) => setConfirmDomainAuth(e.target.checked)}
            className="mt-0.5"
          />
          <span>{dict.org.confirmDomainAuth}</span>
        </label>

        {domains.length > 0 && (
          <div className="pt-1 space-y-1">
            {domains.map((d) => (
              <div
                key={d.id}
                className="flex items-center justify-between text-xs qs-card-alt rounded-lg px-2.5 py-1.5"
              >
                <span className="font-mono text-[11px] truncate">{d.domain}</span>
                <button
                  type="button"
                  onClick={() => handleRemoveDomain(d.id)}
                  className="text-rose-400 hover:text-rose-300 cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>
        )}
      </form>

      <div className="qs-card rounded-xl p-3 space-y-2">
        <div className="text-xs font-semibold flex items-center gap-1.5">
          <Bell className="w-3.5 h-3.5 text-amber-400" />
          {dict.org.alertsTitle} ({alerts.filter((a) => !a.acknowledged).length})
        </div>
        {alerts.length === 0 ? (
          <div className="text-[11px] qs-muted">{dict.org.noAlerts}</div>
        ) : (
          <div className="space-y-1.5">
            {alerts.slice(0, 8).map((a) => (
              <div
                key={a.id}
                className={`rounded-lg p-2 text-[11px] qs-card-alt flex items-start justify-between gap-2 ${
                  a.acknowledged ? 'opacity-55' : ''
                }`}
              >
                <div>
                  <div className="font-semibold text-amber-400 uppercase text-[10px]">
                    {a.severity} · {a.domain}
                  </div>
                  <div className="qs-muted leading-snug">{a.message}</div>
                </div>
                {!a.acknowledged && (
                  <button
                    type="button"
                    onClick={() => handleAckAlert(a.id)}
                    className="text-emerald-400 hover:text-emerald-300 shrink-0 cursor-pointer"
                    title={dict.org.acknowledge}
                  >
                    <Check className="w-4 h-4" />
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
