"""Pydantic v2 API schemas with explicit data provenance and confidence tracking."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class Provenance(str, Enum):
    OBSERVED = "observed"
    BACKEND_VERIFIED = "backend_verified"
    INFERRED = "inferred"
    UNKNOWN = "unknown"


class PqcStatus(str, Enum):
    DETECTED = "detected"
    NOT_DETECTED = "not_detected"
    UNKNOWN = "unknown"


class ConfidenceLevel(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"


class TrackedValue(BaseModel):
    value: Any = None
    provenance: Provenance = Provenance.UNKNOWN
    evidence: str | None = None


class FindingItem(BaseModel):
    id: str
    severity: Severity
    category: str
    title: str
    description: str
    evidence: str
    recommendation: str
    provenance: Provenance = Provenance.BACKEND_VERIFIED


class CertificateSummary(BaseModel):
    subject_cn: str | None = None
    issuer_cn: str | None = None
    issuer_org: str | None = None
    not_before: str | None = None
    not_after: str | None = None
    days_until_expiry: int | None = None
    is_expired: bool | None = None
    signature_algorithm: str | None = None
    public_key_algorithm: str | None = None
    public_key_bits: int | None = None
    san_count: int = 0
    san_preview: list[str] = Field(default_factory=list)
    serial_number: str | None = None
    provenance: Provenance = Provenance.UNKNOWN


class DnsCaaSummary(BaseModel):
    present: bool = False
    records: list[str] = Field(default_factory=list)
    queried_domain: str | None = None
    error: str | None = None
    provenance: Provenance = Provenance.UNKNOWN


class PqcProbeDetail(BaseModel):
    attempted: bool = False
    server_responded_tls13: bool = False
    selected_group_id: str | None = None
    selected_group_name: str | None = None
    is_hybrid_pqc: bool = False
    is_hello_retry_request: bool = False
    offered_groups: list[str] = Field(default_factory=list)
    negotiated_cipher_suite: str | None = None
    error: str | None = None
    provenance: Provenance = Provenance.UNKNOWN


class ReadinessAssessmentSummary(BaseModel):
    overall_score: int = Field(ge=0, le=100)
    confidence: ConfidenceLevel
    disclaimer: str
    methodology: str
    category_scores: dict[str, int]
    assessment_summary: str
    hndl_risk_note: str
    limitations: list[str]
    findings: list[FindingItem]
    recommendations: list[str]


class TlsScanRequest(BaseModel):
    domain: str = Field(..., min_length=1, max_length=255)
    port: int = Field(default=443, ge=1, le=65535)
    authorized_submission: bool = Field(
        default=False,
        description="Set true when submitting an authorized organizational domain assessment.",
    )
    authorization_confirmed: bool = Field(
        default=False,
        description="Explicit user confirmation that they are authorized to assess this domain.",
    )


class TlsScanResponse(BaseModel):
    scan_id: str
    domain: str
    port: int
    resolved_ip: str | None = None
    scanned_at: datetime
    connection_status: str
    tls_version: TrackedValue
    supported_tls_versions: list[str] = Field(default_factory=list)
    legacy_tls_versions: list[str] = Field(default_factory=list)
    dns_caa: DnsCaaSummary = Field(default_factory=DnsCaaSummary)
    cipher_suite: TrackedValue
    key_exchange_group: TrackedValue
    pqc_key_establishment: PqcStatus
    pqc_key_establishment_provenance: Provenance
    pqc_digital_signature: PqcStatus
    pqc_digital_signature_provenance: Provenance
    pqc_auth_vs_kex_note: str
    certificate: CertificateSummary
    pqc_probe: PqcProbeDetail
    readiness: ReadinessAssessmentSummary
    authorized_submission: bool = False
    triggered_alerts: list[dict[str, Any]] = Field(default_factory=list)


class BatchScanRequest(BaseModel):
    domains: list[str] = Field(..., min_length=1, max_length=20)
    port: int = Field(default=443, ge=1, le=65535)


class BatchScanItemResult(BaseModel):
    domain: str
    status: str
    error: str | None = None
    result: TlsScanResponse | None = None


class BatchScanResponse(BaseModel):
    total: int
    succeeded: int
    failed: int
    items: list[BatchScanItemResult]


class ScanHistoryItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    domain: str
    port: int
    tls_version: str | None = None
    key_exchange_group: str | None = None
    pqc_key_establishment: str
    pqc_digital_signature: str
    cert_signature_algorithm: str | None = None
    readiness_score: int
    confidence: str
    authorized_submission: bool
    created_at: datetime


class RegisterRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=255)
    password: str = Field(..., min_length=8, max_length=128)
    full_name: str = Field(..., min_length=2, max_length=200)
    organization_name: str = Field(..., min_length=2, max_length=200)
    industry: str = Field(default="Technology", max_length=120)
    country: str = Field(default="TR", max_length=80)


class LoginRequest(BaseModel):
    email: str
    password: str


class AuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: dict[str, Any]
    organization: dict[str, Any]
    role: str


class AuthorizedDomainCreate(BaseModel):
    domain: str = Field(..., min_length=3, max_length=255)
    authorization_confirmed: bool = Field(..., description="Must be true to register domain.")
    criticality: str = Field(default="medium", pattern="^(low|medium|high|critical)$")
    alert_on_no_pqc: bool = True
    alert_cert_expiry_days: int = Field(default=30, ge=1, le=365)
    alert_on_tls_below_13: bool = True


class AuthorizedDomainResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    domain: str
    authorization_confirmed: bool
    criticality: str
    alert_on_no_pqc: bool
    alert_cert_expiry_days: int
    alert_on_tls_below_13: bool
    created_at: datetime


class ScanAlertResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    domain: str
    scan_id: str | None = None
    severity: str
    code: str
    message: str
    acknowledged: bool
    created_at: datetime


class PartnerApplyRequest(BaseModel):
    company_name: str = Field(..., min_length=2, max_length=160)
    tagline: str = Field(..., min_length=4, max_length=240)
    website_url: str = Field(..., min_length=8, max_length=500)
    logo_url: str | None = Field(default=None, max_length=120000)
    contact_name: str = Field(..., min_length=2, max_length=160)
    contact_phone: str = Field(..., min_length=6, max_length=40)
    contact_email: str = Field(..., min_length=5, max_length=255)
    country: str = Field(default="TR", max_length=40)


class PartnerPublicResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    company_name: str
    tagline: str
    website_url: str
    logo_url: str | None = None
    country: str
    sort_order: int


class PartnerAdminResponse(PartnerPublicResponse):
    contact_name: str = ""
    contact_phone: str = ""
    contact_email: str
    status: str
    click_count: int
    created_at: datetime
    approved_at: datetime | None = None
