"""Unit tests for Quantum Readiness Assessment scoring fixtures."""

from app.scanner.readiness import evaluate_readiness
from app.schemas import CertificateSummary, ConfidenceLevel, PqcStatus, Provenance


def _valid_cert() -> CertificateSummary:
    return CertificateSummary(
        subject_cn="example.com",
        issuer_org="Example CA",
        days_until_expiry=90,
        is_expired=False,
        signature_algorithm="ecdsa-with-SHA256",
        public_key_algorithm="ECDSA (secp256r1)",
        public_key_bits=256,
        provenance=Provenance.BACKEND_VERIFIED,
    )


def test_hybrid_pqc_scores_high_and_flags_classical_signature():
    res = evaluate_readiness(
        tls_version="TLSv1.3",
        cipher_suite="TLS_AES_256_GCM_SHA384",
        key_exchange_group="X25519MLKEM768",
        pqc_kex_status=PqcStatus.DETECTED,
        pqc_sig_status=PqcStatus.NOT_DETECTED,
        certificate=_valid_cert(),
        cert_verified=True,
        verify_error=None,
        connection_ok=True,
        connection_error=None,
    )
    assert res.overall_score >= 85
    assert res.confidence == ConfidenceLevel.HIGH
    assert any(f.id == "PQC-SIG-CLASSICAL" for f in res.findings)
    assert "NOT a certified security guarantee" in res.disclaimer


def test_tls13_without_pqc_is_not_assumed_pqc():
    res = evaluate_readiness(
        tls_version="TLSv1.3",
        cipher_suite="TLS_AES_256_GCM_SHA384",
        key_exchange_group="x25519",
        pqc_kex_status=PqcStatus.NOT_DETECTED,
        pqc_sig_status=PqcStatus.NOT_DETECTED,
        certificate=_valid_cert(),
        cert_verified=True,
        verify_error=None,
        connection_ok=True,
        connection_error=None,
    )
    assert res.category_scores["pqc_key_establishment"] < 30
    assert any(f.id == "PQC-KEX-CLASSICAL" for f in res.findings)


def test_expired_certificate_penalizes_lifecycle():
    expired = _valid_cert()
    expired.is_expired = True
    expired.days_until_expiry = -5
    res = evaluate_readiness(
        tls_version="TLSv1.2",
        cipher_suite="TLS_AES_128_GCM_SHA256",
        key_exchange_group=None,
        pqc_kex_status=PqcStatus.NOT_DETECTED,
        pqc_sig_status=PqcStatus.NOT_DETECTED,
        certificate=expired,
        cert_verified=False,
        verify_error="certificate has expired",
        connection_ok=True,
        connection_error=None,
    )
    assert res.category_scores["certificate_lifecycle"] == 0
    assert any(f.id == "CERT-EXPIRED" for f in res.findings)
    assert any(f.id == "TLS-VERSION-12" for f in res.findings)


def test_unknown_pqc_sets_medium_confidence():
    res = evaluate_readiness(
        tls_version="TLSv1.3",
        cipher_suite="TLS_AES_256_GCM_SHA384",
        key_exchange_group=None,
        pqc_kex_status=PqcStatus.UNKNOWN,
        pqc_sig_status=PqcStatus.NOT_DETECTED,
        certificate=_valid_cert(),
        cert_verified=True,
        verify_error=None,
        connection_ok=True,
        connection_error=None,
    )
    assert res.confidence == ConfidenceLevel.MEDIUM
    assert any(f.id == "PQC-KEX-UNKNOWN" for f in res.findings)


def test_legacy_tls_and_missing_caa_add_findings():
    res = evaluate_readiness(
        tls_version="TLSv1.3",
        cipher_suite="TLS_AES_256_GCM_SHA384",
        key_exchange_group="X25519MLKEM768",
        pqc_kex_status=PqcStatus.DETECTED,
        pqc_sig_status=PqcStatus.NOT_DETECTED,
        certificate=_valid_cert(),
        cert_verified=True,
        verify_error=None,
        connection_ok=True,
        connection_error=None,
        legacy_tls_versions=["TLSv1.0", "TLSv1.1"],
        dns_caa_present=False,
    )
    assert any(f.id == "TLS-LEGACY-ENABLED" for f in res.findings)
    assert any(f.id == "DNS-CAA-MISSING" for f in res.findings)
    assert res.category_scores["tls_protocol"] < 100
