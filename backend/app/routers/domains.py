"""Tenant-isolated authorized domain management and alert configuration endpoints."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuditLog, AuthorizedDomain
from app.scanner.ssrf_guard import TargetValidationError, normalize_hostname
from app.schemas import AuthorizedDomainCreate, AuthorizedDomainResponse
from app.security import AuthContext, get_current_auth

router = APIRouter(prefix="/api/v1/domains", tags=["Authorized Domains"])

WRITE_ROLES = {
    "super_administrator",
    "organization_owner",
    "security_administrator",
    "security_analyst",
    "it_administrator",
}


@router.get("", response_model=list[AuthorizedDomainResponse])
def list_authorized_domains(
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> list[AuthorizedDomain]:
    return (
        db.query(AuthorizedDomain)
        .filter(
            AuthorizedDomain.organization_id == auth.organization.id,
            AuthorizedDomain.deleted_at.is_(None),
        )
        .order_by(AuthorizedDomain.created_at.desc())
        .all()
    )


@router.post("", response_model=AuthorizedDomainResponse, status_code=status.HTTP_201_CREATED)
def add_authorized_domain(
    payload: AuthorizedDomainCreate,
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> AuthorizedDomain:
    if auth.role not in WRITE_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Your role does not permit registering authorized domains.",
        )

    if not payload.authorization_confirmed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit scanning authorization confirmation is required.",
        )

    try:
        hostname = normalize_hostname(payload.domain)
    except TargetValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    existing = (
        db.query(AuthorizedDomain)
        .filter(
            AuthorizedDomain.organization_id == auth.organization.id,
            AuthorizedDomain.domain == hostname,
            AuthorizedDomain.deleted_at.is_(None),
        )
        .first()
    )
    if existing:
        existing.criticality = payload.criticality
        existing.alert_on_no_pqc = payload.alert_on_no_pqc
        existing.alert_cert_expiry_days = payload.alert_cert_expiry_days
        existing.alert_on_tls_below_13 = payload.alert_on_tls_below_13
        db.commit()
        db.refresh(existing)
        return existing

    record = AuthorizedDomain(
        organization_id=auth.organization.id,
        domain=hostname,
        authorization_confirmed=True,
        criticality=payload.criticality,
        alert_on_no_pqc=payload.alert_on_no_pqc,
        alert_cert_expiry_days=payload.alert_cert_expiry_days,
        alert_on_tls_below_13=payload.alert_on_tls_below_13,
        created_by_user_id=auth.user.id,
    )
    db.add(record)
    db.add(
        AuditLog(
            organization_id=auth.organization.id,
            user_id=auth.user.id,
            action="domain.authorized",
            target=hostname,
            details={"criticality": payload.criticality},
        )
    )
    db.commit()
    db.refresh(record)
    return record


@router.delete("/{domain_id}", status_code=status.HTTP_204_NO_CONTENT, response_class=Response)
def delete_authorized_domain(
    domain_id: str,
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> Response:
    if auth.role not in WRITE_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Your role does not permit removing authorized domains.",
        )

    record = (
        db.query(AuthorizedDomain)
        .filter(
            AuthorizedDomain.id == domain_id,
            AuthorizedDomain.organization_id == auth.organization.id,
            AuthorizedDomain.deleted_at.is_(None),
        )
        .first()
    )
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Domain not found.")

    record.deleted_at = datetime.now(timezone.utc)
    db.add(
        AuditLog(
            organization_id=auth.organization.id,
            user_id=auth.user.id,
            action="domain.removed",
            target=record.domain,
            details={},
        )
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
