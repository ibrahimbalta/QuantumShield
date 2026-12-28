"""TLS/PQC scanning, scan history, and domain alert evaluation endpoints."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuditLog, AuthorizedDomain, ScanAlert, TlsScan
from app.scanner.ssrf_guard import TargetValidationError
from app.scanner.tls_inspector import inspect_tls_target
from app.schemas import (
    BatchScanItemResult,
    BatchScanRequest,
    BatchScanResponse,
    PqcStatus,
    ScanAlertResponse,
    ScanHistoryItem,
    TlsScanRequest,
    TlsScanResponse,
)
from app.security import AuthContext, get_current_auth, get_optional_auth

router = APIRouter(prefix="/api/v1", tags=["TLS & PQC Scans"])


def _evaluate_domain_alerts(
    db: Session,
    org_id: str,
    domain: str,
    scan_id: str,
    result: TlsScanResponse,
) -> list[dict[str, Any]]:
    rule = (
        db.query(AuthorizedDomain)
        .filter(
            AuthorizedDomain.organization_id == org_id,
            AuthorizedDomain.domain == domain,
            AuthorizedDomain.deleted_at.is_(None),
        )
        .first()
    )
    if not rule:
        return []

    alerts_to_create: list[tuple[str, str, str]] = []
    if rule.alert_on_no_pqc and result.pqc_key_establishment != PqcStatus.DETECTED:
        alerts_to_create.append(
            (
                "high",
                "NO_PQC_KEY_EXCHANGE",
                f"{domain}: Hybrid post-quantum key establishment (e.g. X25519MLKEM768) was not detected.",
            )
        )

    if rule.alert_on_tls_below_13 and result.tls_version.value and result.tls_version.value != "TLSv1.3":
        alerts_to_create.append(
            (
                "high",
                "TLS_BELOW_13",
                f"{domain}: Negotiated {result.tls_version.value} instead of TLS 1.3.",
            )
        )

    if (
        result.certificate.days_until_expiry is not None
        and result.certificate.days_until_expiry <= rule.alert_cert_expiry_days
    ):
        sev = "critical" if result.certificate.is_expired else "medium"
        alerts_to_create.append(
            (
                sev,
                "CERT_EXPIRY_WARNING",
                f"{domain}: Certificate expires in {result.certificate.days_until_expiry} days.",
            )
        )

    triggered: list[dict[str, Any]] = []
    for severity, code, message in alerts_to_create:
        alert = ScanAlert(
            organization_id=org_id,
            domain=domain,
            scan_id=scan_id,
            severity=severity,
            code=code,
            message=message,
        )
        db.add(alert)
        triggered.append({"severity": severity, "code": code, "message": message})
    return triggered


@router.post("/scans/tls", response_model=TlsScanResponse)
def run_tls_scan(
    payload: TlsScanRequest,
    auth: AuthContext | None = Depends(get_optional_auth),
    db: Session = Depends(get_db),
) -> TlsScanResponse:
    if payload.authorized_submission:
        if auth is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Organization login is required to submit an authorized domain assessment.",
            )
        if not payload.authorization_confirmed:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="You must confirm scanning authorization before submitting an organizational assessment.",
            )

    scan_id = str(uuid.uuid4())
    try:
        result = inspect_tls_target(
            raw_domain=payload.domain,
            port=payload.port,
            scan_id=scan_id,
            authorized_submission=payload.authorized_submission,
        )
    except TargetValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    org_id = auth.organization.id if auth else None
    user_id = auth.user.id if auth else None

    triggered_alerts: list[dict[str, Any]] = []
    if org_id:
        triggered_alerts = _evaluate_domain_alerts(db, org_id, result.domain, scan_id, result)
        result.triggered_alerts = triggered_alerts

    scan_record = TlsScan(
        id=scan_id,
        organization_id=org_id,
        requested_by_user_id=user_id,
        domain=result.domain,
        port=result.port,
        resolved_ip=result.resolved_ip,
        status="completed",
        tls_version=str(result.tls_version.value) if result.tls_version.value else None,
        cipher_suite=str(result.cipher_suite.value) if result.cipher_suite.value else None,
        key_exchange_group=(
            str(result.key_exchange_group.value) if result.key_exchange_group.value else None
        ),
        pqc_key_establishment=result.pqc_key_establishment.value,
        pqc_digital_signature=result.pqc_digital_signature.value,
        cert_signature_algorithm=result.certificate.signature_algorithm,
        readiness_score=result.readiness.overall_score,
        confidence=result.readiness.confidence.value,
        authorized_submission=payload.authorized_submission,
        report_json=result.model_dump(mode="json"),
    )
    db.add(scan_record)
    db.add(
        AuditLog(
            organization_id=org_id,
            user_id=user_id,
            action="scan.tls.executed",
            target=f"{result.domain}:{result.port}",
            details={
                "scan_id": scan_id,
                "pqc_kex": result.pqc_key_establishment.value,
                "score": result.readiness.overall_score,
                "authorized_submission": payload.authorized_submission,
            },
        )
    )
    db.commit()
    return result


@router.post("/scans/batch", response_model=BatchScanResponse)
def run_batch_tls_scan(
    payload: BatchScanRequest,
    auth: AuthContext | None = Depends(get_optional_auth),
    db: Session = Depends(get_db),
) -> BatchScanResponse:
    """Scan up to 20 domains with per-domain SSRF validation and isolated error handling."""
    items: list[BatchScanItemResult] = []
    succeeded = 0
    failed = 0
    org_id = auth.organization.id if auth else None
    user_id = auth.user.id if auth else None

    seen: set[str] = set()
    for raw in payload.domains:
        cleaned = raw.strip()
        if not cleaned or cleaned.lower() in seen:
            continue
        seen.add(cleaned.lower())

        scan_id = str(uuid.uuid4())
        try:
            res = inspect_tls_target(
                raw_domain=cleaned,
                port=payload.port,
                scan_id=scan_id,
                authorized_submission=False,
            )
            if org_id:
                res.triggered_alerts = _evaluate_domain_alerts(db, org_id, res.domain, scan_id, res)
            db.add(
                TlsScan(
                    id=scan_id,
                    organization_id=org_id,
                    requested_by_user_id=user_id,
                    domain=res.domain,
                    port=res.port,
                    resolved_ip=res.resolved_ip,
                    status="completed",
                    tls_version=str(res.tls_version.value) if res.tls_version.value else None,
                    cipher_suite=str(res.cipher_suite.value) if res.cipher_suite.value else None,
                    key_exchange_group=(
                        str(res.key_exchange_group.value) if res.key_exchange_group.value else None
                    ),
                    pqc_key_establishment=res.pqc_key_establishment.value,
                    pqc_digital_signature=res.pqc_digital_signature.value,
                    cert_signature_algorithm=res.certificate.signature_algorithm,
                    readiness_score=res.readiness.overall_score,
                    confidence=res.readiness.confidence.value,
                    authorized_submission=False,
                    report_json=res.model_dump(mode="json"),
                )
            )
            items.append(BatchScanItemResult(domain=res.domain, status="completed", result=res))
            succeeded += 1
        except TargetValidationError as exc:
            items.append(BatchScanItemResult(domain=cleaned, status="blocked", error=str(exc)))
            failed += 1
        except Exception as exc:  # noqa: BLE001
            items.append(BatchScanItemResult(domain=cleaned, status="failed", error=str(exc)))
            failed += 1

    db.commit()
    return BatchScanResponse(
        total=len(items),
        succeeded=succeeded,
        failed=failed,
        items=items,
    )


@router.get("/scans/history", response_model=list[ScanHistoryItem])
def get_scan_history(
    limit: int = Query(default=25, ge=1, le=100),
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> list[TlsScan]:
    return (
        db.query(TlsScan)
        .filter(TlsScan.organization_id == auth.organization.id)
        .order_by(TlsScan.created_at.desc())
        .limit(limit)
        .all()
    )


@router.get("/scans/{scan_id}", response_model=TlsScanResponse)
def get_scan_detail(
    scan_id: str,
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> dict:
    scan = (
        db.query(TlsScan)
        .filter(TlsScan.id == scan_id, TlsScan.organization_id == auth.organization.id)
        .first()
    )
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    return scan.report_json


@router.get("/alerts", response_model=list[ScanAlertResponse])
def list_alerts(
    limit: int = Query(default=30, ge=1, le=100),
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> list[ScanAlert]:
    return (
        db.query(ScanAlert)
        .filter(ScanAlert.organization_id == auth.organization.id)
        .order_by(ScanAlert.created_at.desc())
        .limit(limit)
        .all()
    )


@router.post("/alerts/{alert_id}/acknowledge", response_model=ScanAlertResponse)
def acknowledge_alert(
    alert_id: str,
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> ScanAlert:
    alert = (
        db.query(ScanAlert)
        .filter(ScanAlert.id == alert_id, ScanAlert.organization_id == auth.organization.id)
        .first()
    )
    if not alert:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    alert.acknowledged = True
    db.commit()
    db.refresh(alert)
    return alert
