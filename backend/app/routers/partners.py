"""Partner / Sponsor showcase, application intake, click tracking, and admin approval endpoints."""

from __future__ import annotations

import hmac
from datetime import datetime, timezone
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, Header, HTTPException, Response, status
from fastapi.responses import HTMLResponse
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models import AuditLog, Partner
from app.schemas import PartnerAdminResponse, PartnerApplyRequest, PartnerPublicResponse

router = APIRouter(prefix="/api/v1/partners", tags=["Partners & Sponsors"])


def _validate_https_url(raw: str, field_name: str) -> str:
    cleaned = raw.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme != "https" or not parsed.netloc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"{field_name} must be a valid https:// URL.",
        )
    return cleaned


def _require_admin(x_admin_key: str | None = Header(default=None, alias="X-Admin-Key")) -> None:
    settings = get_settings()
    if not x_admin_key or not hmac.compare_digest(x_admin_key.strip(), settings.admin_api_key):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Valid X-Admin-Key header is required.",
        )


@router.get("", response_model=list[PartnerPublicResponse])
def list_approved_partners(db: Session = Depends(get_db)) -> list[Partner]:
    """Return only admin-approved partners for display in the Chrome extension."""
    return (
        db.query(Partner)
        .filter(Partner.status == "approved")
        .order_by(Partner.sort_order.asc(), Partner.created_at.desc())
        .limit(12)
        .all()
    )


ALLOWED_IMAGE_DATA_PREFIXES = (
    "data:image/png;base64,",
    "data:image/jpeg;base64,",
    "data:image/webp;base64,",
)


def _validate_logo_value(raw: str) -> str:
    cleaned = raw.strip()
    if cleaned.startswith(ALLOWED_IMAGE_DATA_PREFIXES):
        if len(cleaned) > 120_000:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded logo is too large (max ~90 KB).",
            )
        return cleaned
    return _validate_https_url(cleaned, "logo_url")


@router.post("/apply", response_model=PartnerAdminResponse, status_code=status.HTTP_201_CREATED)
def apply_as_partner(payload: PartnerApplyRequest, db: Session = Depends(get_db)) -> Partner:
    """Public endpoint for cybersecurity firms to request a sponsored partner listing."""
    website = _validate_https_url(payload.website_url, "website_url")
    logo: str | None = None
    if payload.logo_url and payload.logo_url.strip():
        logo = _validate_logo_value(payload.logo_url)

    record = Partner(
        company_name=payload.company_name.strip(),
        tagline=payload.tagline.strip(),
        website_url=website,
        logo_url=logo,
        contact_name=payload.contact_name.strip(),
        contact_phone=payload.contact_phone.strip(),
        contact_email=payload.contact_email.strip().lower(),
        country=payload.country.strip().upper(),
        status="pending",
    )
    db.add(record)
    db.add(
        AuditLog(
            action="partner.applied",
            target=record.company_name,
            details={"website_url": website, "contact_email": record.contact_email},
        )
    )
    db.commit()
    db.refresh(record)
    return record


@router.post("/{partner_id}/click", status_code=status.HTTP_204_NO_CONTENT, response_class=Response)
def track_partner_click(partner_id: str, db: Session = Depends(get_db)) -> Response:
    """Increment click counter for an approved partner link."""
    partner = (
        db.query(Partner)
        .filter(Partner.id == partner_id, Partner.status == "approved")
        .first()
    )
    if partner:
        partner.click_count += 1
        db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/admin/all", response_model=list[PartnerAdminResponse])
def admin_list_all_partners(
    _admin: None = Depends(_require_admin),
    db: Session = Depends(get_db),
) -> list[Partner]:
    return db.query(Partner).order_by(Partner.created_at.desc()).all()


@router.post("/admin/{partner_id}/approve", response_model=PartnerAdminResponse)
def admin_approve_partner(
    partner_id: str,
    _admin: None = Depends(_require_admin),
    db: Session = Depends(get_db),
) -> Partner:
    partner = db.query(Partner).filter(Partner.id == partner_id).first()
    if not partner:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Partner not found.")
    partner.status = "approved"
    partner.approved_at = datetime.now(timezone.utc)
    db.add(
        AuditLog(
            action="partner.approved",
            target=partner.company_name,
            details={"partner_id": partner.id},
        )
    )
    db.commit()
    db.refresh(partner)
    return partner


@router.post("/admin/{partner_id}/reject", response_model=PartnerAdminResponse)
def admin_reject_partner(
    partner_id: str,
    _admin: None = Depends(_require_admin),
    db: Session = Depends(get_db),
) -> Partner:
    partner = db.query(Partner).filter(Partner.id == partner_id).first()
    if not partner:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Partner not found.")
    partner.status = "rejected"
    db.commit()
    db.refresh(partner)
    return partner


@router.delete("/admin/{partner_id}", status_code=status.HTTP_204_NO_CONTENT, response_class=Response)
def admin_delete_partner(
    partner_id: str,
    _admin: None = Depends(_require_admin),
    db: Session = Depends(get_db),
) -> Response:
    partner = db.query(Partner).filter(Partner.id == partner_id).first()
    if not partner:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Partner not found.")
    db.delete(partner)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


admin_ui_router = APIRouter(tags=["Admin UI"])


@admin_ui_router.get("/admin/partners", response_class=HTMLResponse, include_in_schema=False)
def serve_partner_admin_console() -> str:
    """Private backend-hosted Partner Admin panel (never bundled in Chrome extension)."""
    return """<!doctype html>
<html lang="tr">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>QuantumShield — Partner Admin Paneli</title>
  <style>
    body { font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #0b132b; color: #f1f5f9; margin: 0; padding: 32px; }
    .wrap { max-width: 1080px; margin: 0 auto; }
    h1 { margin: 0 0 4px; font-size: 22px; }
    .muted { color: #94a3b8; font-size: 13px; }
    .card { background: #111c3a; border: 1px solid #243665; border-radius: 12px; padding: 18px; margin-top: 18px; }
    .row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
    input { background: #18264d; border: 1px solid #243665; color: #f1f5f9; padding: 9px 12px; border-radius: 8px; font-family: monospace; width: 340px; }
    button { border: none; border-radius: 8px; padding: 9px 14px; font-weight: 600; cursor: pointer; font-size: 12px; }
    .btn-primary { background: #0ea5e9; color: #fff; }
    .btn-approve { background: #10b981; color: #052e16; }
    .btn-reject { background: #f59e0b; color: #451a03; }
    .btn-del { background: #ef4444; color: #fff; }
    table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 13px; }
    th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #243665; vertical-align: top; }
    th { background: #18264d; color: #94a3b8; font-size: 11px; text-transform: uppercase; }
    .badge { padding: 3px 8px; border-radius: 6px; font-size: 11px; font-weight: 700; text-transform: uppercase; }
    .approved { background: rgba(16,185,129,.2); color: #34d399; }
    .pending { background: rgba(245,158,11,.2); color: #fbbf24; }
    .rejected { background: rgba(239,68,68,.2); color: #f87171; }
    a { color: #38bdf8; }
    .err { color: #fb7185; font-size: 13px; margin-top: 8px; }
  </style>
</head>
<body>
  <div class="wrap">
    <h1>QuantumShield — Partner & Sponsor Yönetici Paneli</h1>
    <div class="muted">Bu panel yalnızca sizin backend sunucunuzda çalışır; Chrome eklentisi paketinde yer almaz.</div>

    <div class="card">
      <div class="row">
        <input id="adminKey" type="password" placeholder="QUANTUMSHIELD_ADMIN_API_KEY girin..." />
        <button class="btn-primary" onclick="loadPartners()">Başvuruları Getir</button>
      </div>
      <div id="err" class="err"></div>
    </div>

    <div id="tableWrap" class="card" style="display:none;">
      <table>
        <thead>
          <tr>
            <th>Firma & Hizmet</th>
            <th>Yetkili & İletişim</th>
            <th>Durum</th>
            <th>Tıklama</th>
            <th>İşlemler</th>
          </tr>
        </thead>
        <tbody id="tbody"></tbody>
      </table>
    </div>
  </div>
  <script>
    const keyInput = document.getElementById('adminKey');
    const saved = sessionStorage.getItem('qs_admin_key');
    if (saved) keyInput.value = saved;

    function esc(s) {
      return String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
    }

    async function api(path, method='GET') {
      const key = keyInput.value.trim();
      sessionStorage.setItem('qs_admin_key', key);
      const res = await fetch(path, { method, headers: { 'X-Admin-Key': key } });
      if (res.status === 204) return null;
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || ('HTTP ' + res.status));
      return data;
    }

    async function loadPartners() {
      const err = document.getElementById('err');
      err.textContent = '';
      try {
        const list = await api('/api/v1/partners/admin/all');
        const tbody = document.getElementById('tbody');
        document.getElementById('tableWrap').style.display = 'block';
        if (!list.length) {
          tbody.innerHTML = '<tr><td colspan="5" class="muted">Henüz başvuru yok.</td></tr>';
          return;
        }
        tbody.innerHTML = list.map(p => `
          <tr>
            <td>
              <div style="display:flex;align-items:center;gap:10px;">
                ${p.logo_url ? `<img src="${esc(p.logo_url)}" alt="" style="width:36px;height:36px;object-fit:contain;background:#fff;border-radius:6px;padding:2px;" />` : ''}
                <div><strong>${esc(p.company_name)}</strong> (${esc(p.country)})<br/><span class="muted">${esc(p.tagline)}</span></div>
              </div>
            </td>
            <td>
              <strong>${esc(p.contact_name)}</strong><br/>
              <span style="color:#fbbf24;font-family:monospace">${esc(p.contact_phone)}</span><br/>
              <span style="font-family:monospace">${esc(p.contact_email)}</span><br/>
              <a href="${esc(p.website_url)}" target="_blank" rel="noopener">${esc(p.website_url)}</a>
            </td>
            <td><span class="badge ${esc(p.status)}">${esc(p.status)}</span></td>
            <td style="font-family:monospace">${p.click_count}</td>
            <td style="white-space:nowrap">
              ${p.status !== 'approved' ? `<button class="btn-approve" onclick="act('${p.id}','approve')">Onayla</button> ` : ''}
              ${p.status !== 'rejected' ? `<button class="btn-reject" onclick="act('${p.id}','reject')">Reddet</button> ` : ''}
              <button class="btn-del" onclick="del('${p.id}')">Sil</button>
            </td>
          </tr>
        `).join('');
      } catch (e) {
        err.textContent = e.message;
      }
    }

    async function act(id, action) {
      await api('/api/v1/partners/admin/' + id + '/' + action, 'POST');
      await loadPartners();
    }

    async function del(id) {
      if (!confirm('Bu başvuruyu kalıcı olarak silmek istiyor musunuz?')) return;
      await api('/api/v1/partners/admin/' + id, 'DELETE');
      await loadPartners();
    }
  </script>
</body>
</html>"""
