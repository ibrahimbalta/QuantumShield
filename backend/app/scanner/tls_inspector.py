"""Real TLS handshake, certificate chain, and protocol inspection service."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from app.config import get_settings
from app.scanner.dns_caa import query_dns_caa
from app.scanner.pqc_probe import probe_pqc_key_exchange
from app.scanner.readiness import evaluate_readiness
from app.scanner.ssrf_guard import resolve_and_validate_target
from app.schemas import (
    CertificateSummary,
    PqcStatus,
    Provenance,
    TlsScanResponse,
    TrackedValue,
)

PQC_SIGNATURE_KEYWORDS = ("ML-DSA", "SLH-DSA", "DILITHIUM", "SPHINCS", "FALCON")


def _extract_public_key_info(cert: x509.Certificate) -> tuple[str, int | None]:
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        return "RSA", pub.key_size
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return f"ECDSA ({pub.curve.name})", pub.key_size
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448", 448
    if isinstance(pub, dsa.DSAPublicKey):
        return "DSA", pub.key_size
    return pub.__class__.__name__, None


def _parse_certificate(der_bytes: bytes) -> CertificateSummary:
    cert = x509.load_der_x509_certificate(der_bytes)
    now = datetime.now(timezone.utc)

    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    days_until_expiry = (not_after - now).days
    is_expired = now > not_after

    def _first_attr(name: x509.Name, oid: x509.ObjectIdentifier) -> str | None:
        attrs = name.get_attributes_for_oid(oid)
        return str(attrs[0].value) if attrs else None

    subject_cn = _first_attr(cert.subject, x509.NameOID.COMMON_NAME)
    issuer_cn = _first_attr(cert.issuer, x509.NameOID.COMMON_NAME)
    issuer_org = _first_attr(cert.issuer, x509.NameOID.ORGANIZATION_NAME)

    try:
        san_ext = cert.extensions.get_extension_for_oid(x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        sans = [str(v) for v in san_ext.value.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound:
        sans = []

    sig_alg = cert.signature_algorithm_oid._name or str(cert.signature_algorithm_oid.dotted_string)
    pub_alg, pub_bits = _extract_public_key_info(cert)

    return CertificateSummary(
        subject_cn=subject_cn,
        issuer_cn=issuer_cn,
        issuer_org=issuer_org,
        not_before=not_before.isoformat(),
        not_after=not_after.isoformat(),
        days_until_expiry=days_until_expiry,
        is_expired=is_expired,
        signature_algorithm=sig_alg,
        public_key_algorithm=pub_alg,
        public_key_bits=pub_bits,
        san_count=len(sans),
        san_preview=sans[:10],
        serial_number=format(cert.serial_number, "x"),
        provenance=Provenance.BACKEND_VERIFIED,
    )


def _probe_tls_version(
    hostname: str,
    target_ip: str,
    port: int,
    version: ssl.TLSVersion,
    timeout: float,
) -> bool:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = version
    ctx.maximum_version = version
    try:
        with socket.create_connection((target_ip, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
                return tls_sock.version() is not None
    except OSError:
        return False


def _handshake_tls(
    hostname: str,
    target_ip: str,
    port: int,
    timeout: float,
) -> dict[str, Any]:
    """Perform a verified TLS handshake; fall back to unverified cert capture if verification fails."""
    ctx = ssl.create_default_context()
    verified = True
    verify_error: str | None = None

    for attempt in range(2):
        try:
            with socket.create_connection((target_ip, port), timeout=timeout) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
                    cipher = tls_sock.cipher()
                    der_cert = tls_sock.getpeercert(binary_form=True)
                    return {
                        "connected": True,
                        "verified": verified,
                        "verify_error": verify_error,
                        "tls_version": tls_sock.version(),
                        "cipher_suite": cipher[0] if cipher else None,
                        "cipher_bits": cipher[2] if cipher else None,
                        "der_cert": der_cert,
                    }
        except ssl.SSLCertVerificationError as exc:
            if attempt == 0:
                verified = False
                verify_error = str(exc)
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                continue
            return {"connected": False, "error": str(exc)}
        except OSError as exc:
            return {"connected": False, "error": str(exc)}

    return {"connected": False, "error": "TLS handshake failed."}


def inspect_tls_target(
    raw_domain: str,
    port: int = 443,
    scan_id: str = "",
    authorized_submission: bool = False,
) -> TlsScanResponse:
    """Run full SSRF-safe, real TLS & PQC inspection against a domain."""
    settings = get_settings()
    timeout = settings.scan_timeout_seconds

    hostname, resolved_ip = resolve_and_validate_target(raw_domain, port)

    handshake = _handshake_tls(hostname, resolved_ip, port, timeout)
    pqc_probe = probe_pqc_key_exchange(hostname, resolved_ip, port, timeout=min(timeout, 6.0))

    supported_versions: list[str] = []
    legacy_versions: list[str] = []
    if handshake.get("connected"):
        if _probe_tls_version(hostname, resolved_ip, port, ssl.TLSVersion.TLSv1_3, min(timeout, 3.0)):
            supported_versions.append("TLSv1.3")
        if _probe_tls_version(hostname, resolved_ip, port, ssl.TLSVersion.TLSv1_2, min(timeout, 3.0)):
            supported_versions.append("TLSv1.2")
        for label, ver_enum in (("TLSv1.1", ssl.TLSVersion.TLSv1_1), ("TLSv1.0", ssl.TLSVersion.TLSv1)):
            try:
                if _probe_tls_version(hostname, resolved_ip, port, ver_enum, min(timeout, 2.0)):
                    legacy_versions.append(label)
                    supported_versions.append(label)
            except (ValueError, ssl.SSLError):
                pass

    dns_caa = query_dns_caa(hostname, timeout=2.0)

    tls_ver_str: str | None = handshake.get("tls_version")
    cipher_str: str | None = handshake.get("cipher_suite")

    # Prefer PQC probe's cipher if standard handshake failed on TLS 1.3
    if not tls_ver_str and pqc_probe.server_responded_tls13:
        tls_ver_str = "TLSv1.3"
    if not cipher_str and pqc_probe.negotiated_cipher_suite:
        cipher_str = pqc_probe.negotiated_cipher_suite

    tls_version = TrackedValue(
        value=tls_ver_str,
        provenance=Provenance.BACKEND_VERIFIED if tls_ver_str else Provenance.UNKNOWN,
        evidence=(
            f"Negotiated via live TLS handshake with {resolved_ip}:{port}"
            if tls_ver_str
            else handshake.get("error", "Could not negotiate TLS.")
        ),
    )

    cipher_suite = TrackedValue(
        value=cipher_str,
        provenance=Provenance.BACKEND_VERIFIED if cipher_str else Provenance.UNKNOWN,
        evidence=(
            f"Negotiated cipher suite ({handshake.get('cipher_bits') or 'unknown'}-bit)"
            if cipher_str
            else "No cipher suite observed."
        ),
    )

    if pqc_probe.selected_group_name:
        key_exchange = TrackedValue(
            value=pqc_probe.selected_group_name,
            provenance=Provenance.BACKEND_VERIFIED,
            evidence=(
                f"Observed key_share selected_group={pqc_probe.selected_group_id} "
                f"({pqc_probe.selected_group_name}) in TLS 1.3 "
                f"{'HelloRetryRequest' if pqc_probe.is_hello_retry_request else 'ServerHello'}."
            ),
        )
        pqc_kex_status = PqcStatus.DETECTED if pqc_probe.is_hybrid_pqc else PqcStatus.NOT_DETECTED
        pqc_kex_prov = Provenance.BACKEND_VERIFIED
    elif tls_ver_str and tls_ver_str != "TLSv1.3":
        key_exchange = TrackedValue(
            value=None,
            provenance=Provenance.UNKNOWN,
            evidence=f"Server negotiated {tls_ver_str}; PQC hybrid key_share requires TLS 1.3.",
        )
        pqc_kex_status = PqcStatus.NOT_DETECTED
        pqc_kex_prov = Provenance.INFERRED
    else:
        key_exchange = TrackedValue(
            value=None,
            provenance=Provenance.UNKNOWN,
            evidence=pqc_probe.error or "Server did not expose key_share group to probe.",
        )
        pqc_kex_status = PqcStatus.UNKNOWN
        pqc_kex_prov = Provenance.UNKNOWN

    der_cert: bytes | None = handshake.get("der_cert")
    if der_cert:
        certificate = _parse_certificate(der_cert)
        sig_upper = (certificate.signature_algorithm or "").upper()
        pub_upper = (certificate.public_key_algorithm or "").upper()
        if any(k in sig_upper or k in pub_upper for k in PQC_SIGNATURE_KEYWORDS):
            pqc_sig_status = PqcStatus.DETECTED
        else:
            pqc_sig_status = PqcStatus.NOT_DETECTED
        pqc_sig_prov = Provenance.BACKEND_VERIFIED
    else:
        certificate = CertificateSummary(provenance=Provenance.UNKNOWN)
        pqc_sig_status = PqcStatus.UNKNOWN
        pqc_sig_prov = Provenance.UNKNOWN

    if pqc_kex_status == PqcStatus.DETECTED and pqc_sig_status == PqcStatus.NOT_DETECTED:
        pqc_auth_vs_kex_note = (
            "The connection demonstrates hybrid post-quantum key establishment "
            f"({pqc_probe.selected_group_name}), but the certificate digital signature "
            f"({certificate.signature_algorithm or 'classical'}) remains based on classical cryptography. "
            "Hybrid key establishment protects against Harvest Now, Decrypt Later confidentiality threats, "
            "whereas quantum-resistant authentication (e.g., NIST FIPS 204 ML-DSA / FIPS 205 SLH-DSA) "
            "is a separate security property."
        )
    elif pqc_kex_status == PqcStatus.DETECTED and pqc_sig_status == PqcStatus.DETECTED:
        pqc_auth_vs_kex_note = (
            "Both hybrid/post-quantum key establishment and post-quantum certificate signatures were observed."
        )
    elif pqc_kex_status == PqcStatus.NOT_DETECTED:
        pqc_auth_vs_kex_note = (
            "Neither post-quantum key establishment nor post-quantum certificate signatures were detected. "
            "Key exchange and authentication both rely on classical public-key cryptography."
        )
    else:
        pqc_auth_vs_kex_note = (
            "Post-quantum key establishment could not be conclusively verified from the server response. "
            "Hybrid key establishment and quantum-resistant certificate authentication are distinct properties."
        )

    connection_status = (
        "https_verified"
        if handshake.get("connected") and handshake.get("verified")
        else ("https_cert_warning" if handshake.get("connected") else "connection_failed")
    )

    readiness = evaluate_readiness(
        tls_version=tls_ver_str,
        cipher_suite=cipher_str,
        key_exchange_group=pqc_probe.selected_group_name,
        pqc_kex_status=pqc_kex_status,
        pqc_sig_status=pqc_sig_status,
        certificate=certificate,
        cert_verified=bool(handshake.get("verified")),
        verify_error=handshake.get("verify_error"),
        connection_ok=bool(handshake.get("connected")),
        connection_error=handshake.get("error"),
        legacy_tls_versions=legacy_versions,
        dns_caa_present=(
            dns_caa.present if dns_caa.provenance == Provenance.BACKEND_VERIFIED else None
        ),
    )

    return TlsScanResponse(
        scan_id=scan_id,
        domain=hostname,
        port=port,
        resolved_ip=resolved_ip,
        scanned_at=datetime.now(timezone.utc),
        connection_status=connection_status,
        tls_version=tls_version,
        supported_tls_versions=supported_versions,
        legacy_tls_versions=legacy_versions,
        dns_caa=dns_caa,
        cipher_suite=cipher_suite,
        key_exchange_group=key_exchange,
        pqc_key_establishment=pqc_kex_status,
        pqc_key_establishment_provenance=pqc_kex_prov,
        pqc_digital_signature=pqc_sig_status,
        pqc_digital_signature_provenance=pqc_sig_prov,
        pqc_auth_vs_kex_note=pqc_auth_vs_kex_note,
        certificate=certificate,
        pqc_probe=pqc_probe,
        readiness=readiness,
        authorized_submission=authorized_submission,
    )
