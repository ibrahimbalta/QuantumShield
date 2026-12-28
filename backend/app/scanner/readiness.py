"""Post-Quantum Cryptography Readiness Assessment Engine (0-100 transparent scoring)."""

from __future__ import annotations

from app.schemas import (
    CertificateSummary,
    ConfidenceLevel,
    FindingItem,
    PqcStatus,
    Provenance,
    ReadinessAssessmentSummary,
    Severity,
)


def evaluate_readiness(
    *,
    tls_version: str | None,
    cipher_suite: str | None,
    key_exchange_group: str | None,
    pqc_kex_status: PqcStatus,
    pqc_sig_status: PqcStatus,
    certificate: CertificateSummary,
    cert_verified: bool,
    verify_error: str | None,
    connection_ok: bool,
    connection_error: str | None,
    legacy_tls_versions: list[str] | None = None,
    dns_caa_present: bool | None = None,
) -> ReadinessAssessmentSummary:
    findings: list[FindingItem] = []
    recommendations: list[str] = []

    if not connection_ok:
        findings.append(
            FindingItem(
                id="TLS-CONN-FAIL",
                severity=Severity.CRITICAL,
                category="connectivity",
                title="TLS endpoint unreachable or handshake failed",
                description="The backend scanner could not complete a TLS handshake with this target.",
                evidence=connection_error or "Unknown connection failure",
                recommendation="Verify that HTTPS/TLS is enabled on port 443 and reachable from the scanner.",
                provenance=Provenance.BACKEND_VERIFIED,
            )
        )
        return ReadinessAssessmentSummary(
            overall_score=0,
            confidence=ConfidenceLevel.LOW,
            disclaimer=(
                "This score is a technical indicator based on externally observable TLS properties. "
                "It is NOT a certified security guarantee or formal compliance attestation."
            ),
            methodology="Weighted external TLS/PQC posture evaluation (TLS protocol, PQC KEX, PQC signatures, symmetric cipher, certificate lifecycle).",
            category_scores={
                "tls_protocol": 0,
                "pqc_key_establishment": 0,
                "pqc_digital_signatures": 0,
                "symmetric_cipher": 0,
                "certificate_lifecycle": 0,
            },
            assessment_summary="TLS inspection could not complete because the endpoint did not establish a TLS connection.",
            hndl_risk_note=(
                "Unable to assess Harvest Now, Decrypt Later (HNDL) exposure without an observable TLS handshake."
            ),
            limitations=[
                "Only externally observable TLS handshake parameters are assessed.",
                "Internal cryptographic libraries, HSMs, data-at-rest encryption, and backend services are not visible from an external TLS scan.",
            ],
            findings=findings,
            recommendations=["Ensure TLS 1.3 is properly configured and accessible on the target endpoint."],
        )

    # 1. TLS Protocol Posture (weight 20%)
    if tls_version == "TLSv1.3":
        tls_score = 100
    elif tls_version == "TLSv1.2":
        tls_score = 55
        findings.append(
            FindingItem(
                id="TLS-VERSION-12",
                severity=Severity.HIGH,
                category="tls_protocol",
                title="TLS 1.3 not negotiated (TLS 1.2 observed)",
                description=(
                    "The server negotiated TLS 1.2. Post-quantum hybrid key exchange groups "
                    "(such as X25519MLKEM768) require TLS 1.3."
                ),
                evidence=f"Observed protocol: {tls_version}",
                recommendation="Enable TLS 1.3 on the load balancer, CDN, or web server to prepare for hybrid PQC key exchange.",
                provenance=Provenance.BACKEND_VERIFIED,
            )
        )
        recommendations.append("Enable TLS 1.3 to unlock hybrid post-quantum key establishment (FIPS 203 ML-KEM).")
    else:
        tls_score = 15
        findings.append(
            FindingItem(
                id="TLS-VERSION-LEGACY",
                severity=Severity.CRITICAL,
                category="tls_protocol",
                title=f"Legacy or unrecognized TLS version ({tls_version or 'unknown'})",
                description="The endpoint did not negotiate modern TLS 1.2 or TLS 1.3.",
                evidence=f"Observed protocol: {tls_version or 'unknown'}",
                recommendation="Disable deprecated TLS 1.0/1.1 protocols and upgrade immediately to TLS 1.3.",
                provenance=Provenance.BACKEND_VERIFIED,
            )
        )
        recommendations.append("Upgrade immediately to TLS 1.3 and disable deprecated protocols.")

    if legacy_tls_versions:
        tls_score = max(tls_score - 25, 10)
        findings.append(
            FindingItem(
                id="TLS-LEGACY-ENABLED",
                severity=Severity.HIGH,
                category="tls_protocol",
                title=f"Deprecated protocol(s) still accepted: {', '.join(legacy_tls_versions)}",
                description=(
                    "The server still accepts deprecated TLS 1.0/1.1 handshakes, exposing connections "
                    "to downgrade attacks and failing modern cryptographic baselines."
                ),
                evidence=f"Accepted legacy protocols: {', '.join(legacy_tls_versions)}",
                recommendation="Disable TLS 1.0 and TLS 1.1 on all public TLS termination endpoints.",
                provenance=Provenance.BACKEND_VERIFIED,
            )
        )
        recommendations.append(f"Disable deprecated protocols ({', '.join(legacy_tls_versions)}).")

    if dns_caa_present is False:
        findings.append(
            FindingItem(
                id="DNS-CAA-MISSING",
                severity=Severity.LOW,
                category="certificate_lifecycle",
                title="No DNS CAA record detected",
                description=(
                    "Without a DNS CAA (RFC 8659) record, any public Certificate Authority may issue "
                    "certificates for this domain. CAA records improve certificate governance."
                ),
                evidence="DNS CAA query returned no records.",
                recommendation="Publish DNS CAA records restricting certificate issuance to authorized CAs.",
                provenance=Provenance.BACKEND_VERIFIED,
            )
        )

    # 2. PQC Key Establishment (weight 35%)
    if pqc_kex_status == PqcStatus.DETECTED:
        if key_exchange_group in {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}:
            pqc_kex_score = 100
        else:
            # Draft Kyber hybrid detected — good, but migrate to standardized FIPS 203 ML-KEM
            pqc_kex_score = 80
            findings.append(
                FindingItem(
                    id="PQC-KEX-DRAFT",
                    severity=Severity.LOW,
                    category="pqc_key_establishment",
                    title=f"Pre-standard hybrid PQC group detected ({key_exchange_group})",
                    description="The server selected a draft Kyber hybrid group rather than finalized NIST FIPS 203 ML-KEM.",
                    evidence=f"Selected group: {key_exchange_group}",
                    recommendation="Upgrade TLS stack to prefer finalized NIST FIPS 203 X25519MLKEM768 (0x11EC).",
                    provenance=Provenance.BACKEND_VERIFIED,
                )
            )
            recommendations.append("Transition from draft Kyber to finalized NIST FIPS 203 X25519MLKEM768.")
    elif pqc_kex_status == PqcStatus.NOT_DETECTED:
        pqc_kex_score = 15
        findings.append(
            FindingItem(
                id="PQC-KEX-CLASSICAL",
                severity=Severity.HIGH,
                category="pqc_key_establishment",
                title="Classical-only key exchange detected (no PQC hybrid KEX)",
                description=(
                    "TLS 1.3 alone does NOT guarantee post-quantum protection. The server selected a classical "
                    "key exchange group, leaving long-lived sensitive traffic exposed to future Harvest Now, Decrypt Later risks."
                ),
                evidence=f"Selected key exchange group: {key_exchange_group or 'Classical (non-PQC)'}",
                recommendation="Enable NIST FIPS 203 hybrid key exchange (X25519MLKEM768) in your TLS termination layer (CDN, OpenSSL 3.5+, BoringSSL, Nginx/Envoy).",
                provenance=Provenance.BACKEND_VERIFIED,
            )
        )
        recommendations.append("Deploy hybrid post-quantum key exchange (X25519MLKEM768) on TLS 1.3 endpoints.")
    else:
        pqc_kex_score = 25
        findings.append(
            FindingItem(
                id="PQC-KEX-UNKNOWN",
                severity=Severity.UNKNOWN,
                category="pqc_key_establishment",
                title="Key exchange group could not be conclusively verified",
                description="The remote server did not expose a key_share selection to the PQC probe.",
                evidence="PQC probe returned no key_share group.",
                recommendation="Verify server TLS 1.3 named groups directly in your infrastructure configuration.",
                provenance=Provenance.UNKNOWN,
            )
        )

    # 3. PQC Digital Signatures (weight 15%)
    if pqc_sig_status == PqcStatus.DETECTED:
        pqc_sig_score = 100
    elif pqc_sig_status == PqcStatus.NOT_DETECTED:
        pqc_sig_score = 20
        findings.append(
            FindingItem(
                id="PQC-SIG-CLASSICAL",
                severity=Severity.MEDIUM,
                category="pqc_digital_signatures",
                title="Certificate uses classical digital signature algorithm",
                description=(
                    "The server certificate relies on classical public-key cryptography (RSA/ECDSA). "
                    "Public WebPKI CA support for NIST FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA) is still maturing, "
                    "so cryptographic agility and automated certificate lifecycle management are essential."
                ),
                evidence=f"Certificate signature: {certificate.signature_algorithm or 'unknown'} / key: {certificate.public_key_algorithm or 'unknown'}",
                recommendation="Maintain automated certificate rotation (ACME) and prepare PKI/CA migration plans for FIPS 204 (ML-DSA) when WebPKI roots become available.",
                provenance=Provenance.BACKEND_VERIFIED,
            )
        )
    else:
        pqc_sig_score = 20

    # 4. Symmetric Cipher Posture (weight 15%)
    cipher_upper = (cipher_suite or "").upper()
    if "AES_256_GCM" in cipher_upper or "CHACHA20_POLY1305" in cipher_upper:
        sym_score = 100
    elif "AES_128_GCM" in cipher_upper:
        sym_score = 80
        findings.append(
            FindingItem(
                id="SYM-AES-128",
                severity=Severity.LOW,
                category="symmetric_cipher",
                title="AES-128 negotiated instead of AES-256",
                description=(
                    "AES-128 remains secure against classical attacks, but AES-256 provides a wider "
                    "post-quantum security margin against Grover's algorithm."
                ),
                evidence=f"Negotiated cipher suite: {cipher_suite}",
                recommendation="Prefer TLS_AES_256_GCM_SHA384 or TLS_CHACHA20_POLY1305_SHA256 for high-sensitivity endpoints.",
                provenance=Provenance.BACKEND_VERIFIED,
            )
        )
    elif cipher_suite:
        sym_score = 50
    else:
        sym_score = 30

    # 5. Certificate Lifecycle & Trust (weight 15%)
    cert_score = 100
    if not cert_verified:
        cert_score -= 50
        findings.append(
            FindingItem(
                id="CERT-UNTRUSTED",
                severity=Severity.CRITICAL,
                category="certificate_lifecycle",
                title="Certificate chain verification failed",
                description="The server certificate failed standard trust or hostname validation.",
                evidence=verify_error or "Certificate verification error",
                recommendation="Install a valid, trusted certificate chain matching the target hostname.",
                provenance=Provenance.BACKEND_VERIFIED,
            )
        )
        recommendations.append("Fix certificate chain trust/hostname validation errors immediately.")

    if certificate.is_expired:
        cert_score = 0
        findings.append(
            FindingItem(
                id="CERT-EXPIRED",
                severity=Severity.CRITICAL,
                category="certificate_lifecycle",
                title="TLS certificate is expired",
                description="The endpoint is serving an expired digital certificate.",
                evidence=f"NotAfter: {certificate.not_after}",
                recommendation="Renew and deploy a valid certificate immediately and automate renewal.",
                provenance=Provenance.BACKEND_VERIFIED,
            )
        )
    elif certificate.days_until_expiry is not None and certificate.days_until_expiry <= 30:
        cert_score = max(cert_score - 35, 10)
        findings.append(
            FindingItem(
                id="CERT-EXPIRING-SOON",
                severity=Severity.MEDIUM,
                category="certificate_lifecycle",
                title=f"Certificate expires in {certificate.days_until_expiry} days",
                description="Short remaining certificate validity increases operational outage risk.",
                evidence=f"Expires: {certificate.not_after} ({certificate.days_until_expiry} days remaining)",
                recommendation="Ensure automated renewal (ACME/PKI) triggers well before expiration.",
                provenance=Provenance.BACKEND_VERIFIED,
            )
        )

    if certificate.public_key_algorithm == "RSA" and (certificate.public_key_bits or 0) < 2048:
        cert_score = max(cert_score - 40, 0)
        findings.append(
            FindingItem(
                id="CERT-WEAK-RSA",
                severity=Severity.CRITICAL,
                category="certificate_lifecycle",
                title=f"Weak RSA key size ({certificate.public_key_bits} bits)",
                description="RSA keys shorter than 2048 bits are insecure even against classical attackers.",
                evidence=f"RSA {certificate.public_key_bits}-bit key",
                recommendation="Reissue certificate with at least RSA-2048 or ECDSA P-256/P-384.",
                provenance=Provenance.BACKEND_VERIFIED,
            )
        )

    overall = round(
        tls_score * 0.20
        + pqc_kex_score * 0.35
        + pqc_sig_score * 0.15
        + sym_score * 0.15
        + cert_score * 0.15
    )

    if pqc_kex_status == PqcStatus.UNKNOWN:
        confidence = ConfidenceLevel.MEDIUM
    elif cert_verified and tls_version and key_exchange_group:
        confidence = ConfidenceLevel.HIGH
    else:
        confidence = ConfidenceLevel.MEDIUM

    if pqc_kex_status == PqcStatus.DETECTED:
        summary = (
            f"Hybrid post-quantum key establishment ({key_exchange_group}) was verified on TLS 1.3. "
            "Certificate authentication remains classical, which is expected until WebPKI PQC roots mature."
        )
        hndl_note = (
            "Hybrid PQC key establishment significantly reduces Harvest Now, Decrypt Later (HNDL) "
            "confidentiality risk for newly negotiated TLS 1.3 sessions, provided clients also support it."
        )
    else:
        summary = (
            "The endpoint relies on classical public-key cryptography for TLS key establishment and authentication. "
            "Plan a phased migration to NIST FIPS 203 hybrid key exchange (X25519MLKEM768)."
        )
        hndl_note = (
            "Encrypted traffic using classical-only key exchange may be vulnerable to Harvest Now, Decrypt Later "
            "(HNDL) if data requires long-term confidentiality (5-20+ years). This is a structural risk assessment "
            "and does not imply that traffic has actually been intercepted."
        )

    if not recommendations:
        recommendations.append(
            "Continue monitoring TLS configuration and track WebPKI readiness for NIST FIPS 204 (ML-DSA) certificates."
        )

    return ReadinessAssessmentSummary(
        overall_score=max(0, min(100, overall)),
        confidence=confidence,
        disclaimer=(
            "This 0-100 readiness score reflects externally observable TLS/PQC posture only. "
            "It is NOT a certified security guarantee or formal regulatory compliance determination."
        ),
        methodology=(
            "Weighted scoring: PQC Key Establishment (35%), TLS Protocol (20%), "
            "PQC Digital Signatures (15%), Symmetric Cipher Margin (15%), Certificate Lifecycle & Trust (15%)."
        ),
        category_scores={
            "tls_protocol": tls_score,
            "pqc_key_establishment": pqc_kex_score,
            "pqc_digital_signatures": pqc_sig_score,
            "symmetric_cipher": sym_score,
            "certificate_lifecycle": cert_score,
        },
        assessment_summary=summary,
        hndl_risk_note=hndl_note,
        limitations=[
            "Chrome extension APIs cannot directly inspect raw TLS handshake key_share groups; these values are backend-verified via a dedicated TLS 1.3 probe.",
            "External TLS scanning cannot inspect internal cryptographic libraries, database encryption, HSMs, or east-west service mesh traffic.",
            "CDN/edge-terminated TLS may differ from origin server cryptographic configuration.",
        ],
        findings=findings,
        recommendations=recommendations,
    )
