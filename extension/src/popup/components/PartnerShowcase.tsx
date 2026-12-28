import { useEffect, useRef, useState } from 'react';
import { CheckCircle2, ExternalLink, Handshake, Megaphone, Upload, X } from 'lucide-react';
import type { TranslationDict } from '../../i18n/tr';
import {
  applyAsPartner,
  listApprovedPartners,
  trackPartnerClick,
} from '../../services/api';
import type { PartnerPublicItem } from '../../types';

interface Props {
  apiBaseUrl: string;
  dict: TranslationDict;
}

export function PartnerShowcase({ apiBaseUrl, dict }: Props) {
  const [partners, setPartners] = useState<PartnerPublicItem[]>([]);
  const [showForm, setShowForm] = useState(false);
  const [companyName, setCompanyName] = useState('');
  const [tagline, setTagline] = useState('');
  const [websiteUrl, setWebsiteUrl] = useState('https://');
  const [logoUrl, setLogoUrl] = useState('');
  const [contactName, setContactName] = useState('');
  const [contactPhone, setContactPhone] = useState('');
  const [contactEmail, setContactEmail] = useState('');
  const [country, setCountry] = useState('TR');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitted, setSubmitted] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const p = dict.partners;

  function handleLogoFileChange(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    if (!['image/png', 'image/jpeg', 'image/webp'].includes(file.type)) {
      setError('PNG, JPG veya WebP logo yükleyebilirsiniz.');
      return;
    }
    setError(null);
    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = () => {
        const maxDim = 128;
        const scale = Math.min(1, maxDim / Math.max(img.width, img.height));
        const w = Math.max(1, Math.round(img.width * scale));
        const h = Math.max(1, Math.round(img.height * scale));
        const canvas = document.createElement('canvas');
        canvas.width = w;
        canvas.height = h;
        const ctx = canvas.getContext('2d');
        if (!ctx) return;
        ctx.drawImage(img, 0, 0, w, h);
        const dataUrl = canvas.toDataURL('image/png');
        if (dataUrl.length > 115_000) {
          setError('Logo çok büyük, lütfen daha sade bir PNG/JPG seçin.');
          return;
        }
        setLogoUrl(dataUrl);
      };
      img.src = String(reader.result);
    };
    reader.readAsDataURL(file);
    e.target.value = '';
  }

  useEffect(() => {
    void listApprovedPartners(apiBaseUrl)
      .then(setPartners)
      .catch(() => setPartners([]));
  }, [apiBaseUrl]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await applyAsPartner(apiBaseUrl, {
        company_name: companyName,
        tagline,
        website_url: websiteUrl,
        logo_url: logoUrl.trim() || undefined,
        contact_name: contactName,
        contact_phone: contactPhone,
        contact_email: contactEmail,
        country,
      });
      setSubmitted(true);
      setCompanyName('');
      setTagline('');
      setWebsiteUrl('https://');
      setLogoUrl('');
      setContactName('');
      setContactPhone('');
      setContactEmail('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Request failed');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="rounded-xl p-3 space-y-2.5 border border-violet-400/50 bg-gradient-to-br from-violet-600/20 via-indigo-600/15 to-amber-500/10 shadow-sm">
      <div className="space-y-1.5">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-1.5">
            <Handshake className="w-4 h-4 text-amber-400 shrink-0" />
            <span className="text-xs font-bold leading-tight">{p.sectionTitle}</span>
          </div>
          <span className="text-[9px] px-1.5 py-0.5 rounded bg-violet-500/25 text-violet-200 border border-violet-400/40 whitespace-nowrap shrink-0 font-medium">
            {p.sponsoredBadge}
          </span>
        </div>
        <button
          type="button"
          onClick={() => {
            setShowForm((v) => !v);
            setSubmitted(false);
            setError(null);
          }}
          className={`w-full text-[11px] font-bold px-2.5 py-1.5 rounded-lg inline-flex items-center justify-center gap-1.5 cursor-pointer transition-colors ${
            showForm
              ? 'bg-slate-700/70 text-slate-200 hover:bg-slate-600'
              : 'bg-amber-400 hover:bg-amber-300 text-slate-950 shadow-sm'
          }`}
        >
          {showForm ? (
            <>
              <X className="w-3.5 h-3.5" />
              {p.cancelBtn}
            </>
          ) : (
            <>
              <Megaphone className="w-3.5 h-3.5" />
              {p.applyCta}
            </>
          )}
        </button>
      </div>

      {showForm ? (
        submitted ? (
          <div className="rounded-lg p-2.5 bg-emerald-500/15 border border-emerald-500/35 text-emerald-300 text-[11px] flex items-start gap-2">
            <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
            <span>{p.successMsg}</span>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-1.5 pt-1">
            <div className="text-[11px] font-semibold text-amber-300">{p.formTitle}</div>
            <input
              type="text"
              required
              minLength={2}
              placeholder={p.companyName}
              value={companyName}
              onChange={(e) => setCompanyName(e.target.value)}
              className="w-full px-2 py-1.5 text-[11px] rounded-lg qs-card-alt outline-none"
            />
            <input
              type="text"
              required
              minLength={4}
              placeholder={p.tagline}
              value={tagline}
              onChange={(e) => setTagline(e.target.value)}
              className="w-full px-2 py-1.5 text-[11px] rounded-lg qs-card-alt outline-none"
            />
            <input
              type="url"
              required
              placeholder={p.websiteUrl}
              value={websiteUrl}
              onChange={(e) => setWebsiteUrl(e.target.value)}
              className="w-full px-2 py-1.5 text-[11px] font-mono rounded-lg qs-card-alt outline-none"
            />
            <div className="space-y-1.5">
              <div className="flex gap-1.5 items-center">
                <input
                  type="text"
                  placeholder={p.logoUrl}
                  value={logoUrl.startsWith('data:image/') ? '' : logoUrl}
                  onChange={(e) => setLogoUrl(e.target.value)}
                  className="flex-1 px-2 py-1.5 text-[11px] font-mono rounded-lg qs-card-alt outline-none"
                />
                <input
                  ref={fileInputRef}
                  type="file"
                  accept="image/png,image/jpeg,image/webp"
                  onChange={handleLogoFileChange}
                  className="hidden"
                />
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="px-2 py-1.5 rounded-lg qs-card-alt hover:border-amber-400 text-[10px] font-semibold inline-flex items-center gap-1 cursor-pointer whitespace-nowrap shrink-0"
                >
                  <Upload className="w-3 h-3 text-amber-400" />
                  Logo Yükle
                </button>
              </div>
              {logoUrl.startsWith('data:image/') && (
                <div className="flex items-center justify-between gap-2 px-2 py-1 rounded-lg qs-card-alt text-[10px]">
                  <div className="flex items-center gap-2">
                    <img
                      src={logoUrl}
                      alt="Logo preview"
                      className="w-6 h-6 rounded object-contain bg-white p-0.5"
                    />
                    <span className="text-emerald-400 font-medium">Logo yüklendi (128px)</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => setLogoUrl('')}
                    className="text-rose-400 hover:text-rose-300 cursor-pointer"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                </div>
              )}
            </div>
            <div className="grid grid-cols-2 gap-1.5">
              <input
                type="text"
                required
                minLength={2}
                placeholder={p.contactName}
                value={contactName}
                onChange={(e) => setContactName(e.target.value)}
                className="px-2 py-1.5 text-[11px] rounded-lg qs-card-alt outline-none"
              />
              <input
                type="tel"
                required
                minLength={6}
                placeholder={p.contactPhone}
                value={contactPhone}
                onChange={(e) => setContactPhone(e.target.value)}
                className="px-2 py-1.5 text-[11px] font-mono rounded-lg qs-card-alt outline-none"
              />
            </div>
            <div className="grid grid-cols-3 gap-1.5">
              <input
                type="email"
                required
                placeholder={p.contactEmail}
                value={contactEmail}
                onChange={(e) => setContactEmail(e.target.value)}
                className="col-span-2 px-2 py-1.5 text-[11px] rounded-lg qs-card-alt outline-none"
              />
              <input
                type="text"
                required
                maxLength={10}
                placeholder={p.country}
                value={country}
                onChange={(e) => setCountry(e.target.value)}
                className="px-2 py-1.5 text-[11px] rounded-lg qs-card-alt outline-none"
              />
            </div>
            {error && <div className="text-[10px] text-rose-400">{error}</div>}
            <button
              type="submit"
              disabled={submitting}
              className="w-full py-1.5 rounded-lg bg-amber-400 hover:bg-amber-300 text-slate-950 text-[11px] font-bold cursor-pointer disabled:opacity-50"
            >
              {p.submitBtn}
            </button>
          </form>
        )
      ) : partners.length > 0 ? (
        <div className="space-y-1.5">
          {partners.map((partner) => (
            <a
              key={partner.id}
              href={partner.website_url}
              target="_blank"
              rel="noopener noreferrer"
              onClick={() => trackPartnerClick(apiBaseUrl, partner.id)}
              className="flex items-center gap-2.5 p-2 rounded-lg bg-violet-950/45 border border-violet-400/35 hover:border-amber-400/70 transition-colors"
            >
              {partner.logo_url ? (
                <img
                  src={partner.logo_url}
                  alt={partner.company_name}
                  className="w-8 h-8 rounded-md object-contain bg-white p-0.5 shrink-0"
                />
              ) : (
                <div className="w-8 h-8 rounded-md bg-amber-400/20 border border-amber-400/40 text-amber-300 text-xs font-bold flex items-center justify-center shrink-0">
                  {partner.company_name.slice(0, 2).toUpperCase()}
                </div>
              )}
              <div className="min-w-0 flex-1">
                <div className="text-[11px] font-bold truncate">{partner.company_name}</div>
                <div className="text-[10px] qs-muted truncate">{partner.tagline}</div>
              </div>
              <ExternalLink className="w-3.5 h-3.5 text-amber-400 shrink-0" />
            </a>
          ))}
        </div>
      ) : (
        <button
          type="button"
          onClick={() => setShowForm(true)}
          className="w-full text-left p-2.5 rounded-lg bg-violet-500/15 border border-dashed border-amber-400/50 hover:border-amber-300 transition-colors cursor-pointer"
        >
          <div className="text-[11px] font-bold text-amber-300">{p.emptyTitle}</div>
          <p className="text-[10px] opacity-85 leading-snug mt-0.5">{p.emptyDesc}</p>
        </button>
      )}

      <div className="text-[9px] qs-muted text-right">{p.independentNote}</div>
    </div>
  );
}
