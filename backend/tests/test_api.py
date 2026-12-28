"""API integration tests: auth, multi-tenant isolation, authorized domains, SSRF rejection."""

from __future__ import annotations

from datetime import datetime, timezone

from app.schemas import (
    CertificateSummary,
    ConfidenceLevel,
    PqcProbeDetail,
    PqcStatus,
    Provenance,
    ReadinessAssessmentSummary,
    TlsScanResponse,
    TrackedValue,
)


def _register(client, email: str, org_name: str) -> str:
    res = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": "StrongPassword123!",
            "full_name": "Security Admin",
            "organization_name": org_name,
            "country": "TR",
        },
    )
    assert res.status_code == 201
    return res.json()["access_token"]


def test_health_endpoint(client):
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"


def test_tenant_isolation_for_domains_and_history(client, monkeypatch):
    token_a = _register(client, "alice@orga.com", "Org Alpha")
    token_b = _register(client, "bob@orgb.com", "Org Beta")

    # Org A registers an authorized domain
    r_add = client.post(
        "/api/v1/domains",
        headers={"Authorization": f"Bearer {token_a}"},
        json={
            "domain": "alpha.example.com",
            "authorization_confirmed": True,
            "criticality": "critical",
            "alert_on_no_pqc": True,
        },
    )
    assert r_add.status_code == 201

    # Org B MUST NOT see Org A's authorized domains
    r_b_domains = client.get("/api/v1/domains", headers={"Authorization": f"Bearer {token_b}"})
    assert r_b_domains.status_code == 200
    assert r_b_domains.json() == []

    # Mock the network scan in unit tests (clearly labeled test fixture) to verify alert & history isolation
    def _fake_inspect(raw_domain: str, port: int = 443, scan_id: str = "", authorized_submission: bool = False):
        return TlsScanResponse(
            scan_id=scan_id,
            domain=raw_domain,
            port=port,
            resolved_ip="93.184.216.34",
            scanned_at=datetime.now(timezone.utc),
            connection_status="https_verified",
            tls_version=TrackedValue(value="TLSv1.3", provenance=Provenance.BACKEND_VERIFIED),
            supported_tls_versions=["TLSv1.3"],
            cipher_suite=TrackedValue(value="TLS_AES_256_GCM_SHA384", provenance=Provenance.BACKEND_VERIFIED),
            key_exchange_group=TrackedValue(value="x25519", provenance=Provenance.BACKEND_VERIFIED),
            pqc_key_establishment=PqcStatus.NOT_DETECTED,
            pqc_key_establishment_provenance=Provenance.BACKEND_VERIFIED,
            pqc_digital_signature=PqcStatus.NOT_DETECTED,
            pqc_digital_signature_provenance=Provenance.BACKEND_VERIFIED,
            pqc_auth_vs_kex_note="Classical only fixture.",
            certificate=CertificateSummary(days_until_expiry=15, is_expired=False, provenance=Provenance.BACKEND_VERIFIED),
            pqc_probe=PqcProbeDetail(attempted=True, server_responded_tls13=True, selected_group_name="x25519", provenance=Provenance.BACKEND_VERIFIED),
            readiness=ReadinessAssessmentSummary(
                overall_score=52,
                confidence=ConfidenceLevel.HIGH,
                disclaimer="Test fixture",
                methodology="Weighted",
                category_scores={"tls_protocol": 100, "pqc_key_establishment": 15},
                assessment_summary="Classical only",
                hndl_risk_note="HNDL note",
                limitations=[],
                findings=[],
                recommendations=[],
            ),
            authorized_submission=authorized_submission,
        )

    monkeypatch.setattr("app.routers.scans.inspect_tls_target", _fake_inspect)

    r_scan = client.post(
        "/api/v1/scans/tls",
        headers={"Authorization": f"Bearer {token_a}"},
        json={
            "domain": "alpha.example.com",
            "authorized_submission": True,
            "authorization_confirmed": True,
        },
    )
    assert r_scan.status_code == 200
    data = r_scan.json()
    assert len(data["triggered_alerts"]) >= 2  # NO_PQC_KEY_EXCHANGE + CERT_EXPIRY_WARNING

    # Org A sees its history and alerts; Org B sees none
    assert len(client.get("/api/v1/scans/history", headers={"Authorization": f"Bearer {token_a}"}).json()) == 1
    assert len(client.get("/api/v1/scans/history", headers={"Authorization": f"Bearer {token_b}"}).json()) == 0
    assert len(client.get("/api/v1/alerts", headers={"Authorization": f"Bearer {token_a}"}).json()) >= 2
    assert len(client.get("/api/v1/alerts", headers={"Authorization": f"Bearer {token_b}"}).json()) == 0


def test_scan_rejects_ssrf_target(client):
    res = client.post("/api/v1/scans/tls", json={"domain": "169.254.169.254"})
    assert res.status_code == 400
    assert "metadata" in res.json()["detail"].lower() or "blocked" in res.json()["detail"].lower()


def test_authorized_submission_requires_login(client):
    res = client.post(
        "/api/v1/scans/tls",
        json={
            "domain": "example.com",
            "authorized_submission": True,
            "authorization_confirmed": True,
        },
    )
    assert res.status_code == 401


def test_batch_scan_blocks_ssrf_and_isolates_failures(client):
    res = client.post(
        "/api/v1/scans/batch",
        json={"domains": ["169.254.169.254", "localhost"]},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["total"] == 2
    assert body["succeeded"] == 0
    assert body["failed"] == 2
    assert all(item["status"] == "blocked" for item in body["items"])


def test_partner_application_approval_and_click_tracking(client):
    # Reject non-https URLs (XSS/javascript: protection)
    bad = client.post(
        "/api/v1/partners/apply",
        json={
            "company_name": "Bad Corp",
            "tagline": "Test tagline",
            "website_url": "javascript:alert(1)",
            "contact_name": "Test User",
            "contact_phone": "+90 555 000 0000",
            "contact_email": "bad@example.com",
        },
    )
    assert bad.status_code == 400

    # Valid application starts as pending and is NOT publicly visible
    applied = client.post(
        "/api/v1/partners/apply",
        json={
            "company_name": "CyberGuard TR",
            "tagline": "PQC & TLS 1.3 Migration Specialists",
            "website_url": "https://cyberguard.example.com",
            "logo_url": "https://cyberguard.example.com/logo.png",
            "contact_name": "Ahmet Yılmaz",
            "contact_phone": "+90 532 123 45 67",
            "contact_email": "sales@cyberguard.example.com",
            "country": "TR",
        },
    )
    assert applied.status_code == 201
    partner_id = applied.json()["id"]
    assert applied.json()["status"] == "pending"
    assert client.get("/api/v1/partners").json() == []

    # Admin endpoints require valid X-Admin-Key
    assert client.get("/api/v1/partners/admin/all").status_code == 403

    admin_headers = {"X-Admin-Key": "qs-admin-change-me-in-production"}
    approved = client.post(f"/api/v1/partners/admin/{partner_id}/approve", headers=admin_headers)
    assert approved.status_code == 200
    assert approved.json()["status"] == "approved"

    # Now visible publicly and click tracking works
    public_list = client.get("/api/v1/partners").json()
    assert len(public_list) == 1
    assert public_list[0]["company_name"] == "CyberGuard TR"

    assert client.post(f"/api/v1/partners/{partner_id}/click").status_code == 204
    all_admin = client.get("/api/v1/partners/admin/all", headers=admin_headers).json()
    assert all_admin[0]["click_count"] == 1
