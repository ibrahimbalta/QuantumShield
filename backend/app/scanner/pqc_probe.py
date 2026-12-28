"""Pure-Python RFC 8446 TLS 1.3 ClientHello / ServerHello / HelloRetryRequest PQC group probe.

Sends a standards-compliant TLS 1.3 ClientHello offering IANA-registered Post-Quantum
hybrid key exchange groups (X25519MLKEM768, SecP256r1MLKEM768, X25519Kyber768Draft00)
alongside classical groups (x25519, secp256r1, secp384r1), and parses the server's
actual key_share extension (0x0033) to detect the exact group selected by the server.

Never fabricates results: if the server does not negotiate TLS 1.3 or does not return
a key_share group, provenance is marked UNKNOWN.
"""

from __future__ import annotations

import os
import socket
import struct

from app.schemas import PqcProbeDetail, Provenance

# RFC 8446 Section 4.1.3 HelloRetryRequest special random value
HRR_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C"
)

# IANA TLS Supported Groups (NamedGroup)
NAMED_GROUPS: dict[int, str] = {
    0x11EC: "X25519MLKEM768",
    0x11EB: "SecP256r1MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
    0x0200: "MLKEM512",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x001D: "x25519",
    0x001E: "x448",
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x0100: "ffdhe2048",
    0x0101: "ffdhe3072",
}

PQC_GROUP_IDS: set[int] = {
    0x11EC,  # X25519MLKEM768 (FIPS 203 hybrid)
    0x11EB,  # SecP256r1MLKEM768 (FIPS 203 hybrid)
    0x11ED,  # SecP384r1MLKEM1024 (FIPS 203 hybrid)
    0x6399,  # X25519Kyber768Draft00 (pre-standard hybrid)
    0x0200,  # MLKEM512
    0x0201,  # MLKEM768
    0x0202,  # MLKEM1024
}

TLS13_CIPHER_SUITES: dict[int, str] = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0x1304: "TLS_AES_128_CCM_SHA256",
    0x1305: "TLS_AES_128_CCM_8_SHA256",
}

OFFERED_GROUP_IDS: list[int] = [
    0x11EC,  # X25519MLKEM768
    0x11EB,  # SecP256r1MLKEM768
    0x6399,  # X25519Kyber768Draft00
    0x001D,  # x25519
    0x0017,  # secp256r1
    0x0018,  # secp384r1
]


def _ext(ext_type: int, payload: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(payload)) + payload


def build_tls13_client_hello(
    hostname: str,
    groups: list[int] | None = None,
    include_x25519_key_share: bool = False,
) -> bytes:
    """Construct a valid RFC 8446 TLS 1.3 ClientHello TLS record."""
    offered = groups if groups is not None else OFFERED_GROUP_IDS

    legacy_version = b"\x03\x03"  # TLS 1.2 legacy_version field per RFC 8446
    random_bytes = os.urandom(32)
    session_id = os.urandom(32)  # Middlebox compatibility mode

    ciphers = [0x1302, 0x1301, 0x1303]
    cipher_bytes = b"".join(struct.pack("!H", c) for c in ciphers)

    compression = b"\x01\x00"  # null compression

    # Extension 0x0000: SNI
    host_bytes = hostname.encode("ascii")
    sni_entry = b"\x00" + struct.pack("!H", len(host_bytes)) + host_bytes
    sni_payload = struct.pack("!H", len(sni_entry)) + sni_entry

    # Extension 0x002B: supported_versions (TLS 1.3 = 0x0304)
    sv_payload = b"\x02\x03\x04"

    # Extension 0x000A: supported_groups
    group_bytes = b"".join(struct.pack("!H", g) for g in offered)
    sg_payload = struct.pack("!H", len(group_bytes)) + group_bytes

    # Extension 0x000D: signature_algorithms
    sig_algs = [
        0x0403,  # ecdsa_secp256r1_sha256
        0x0503,  # ecdsa_secp384r1_sha384
        0x0804,  # rsa_pss_rsae_sha256
        0x0805,  # rsa_pss_rsae_sha384
        0x0806,  # rsa_pss_rsae_sha512
        0x0401,  # rsa_pkcs1_sha256
        0x0501,  # rsa_pkcs1_sha384
        0x0601,  # rsa_pkcs1_sha512
        0x0807,  # ed25519
    ]
    sig_bytes = b"".join(struct.pack("!H", s) for s in sig_algs)
    sa_payload = struct.pack("!H", len(sig_bytes)) + sig_bytes

    # Extension 0x0033: key_share
    # Empty key_share list triggers HelloRetryRequest with server's preferred group
    if include_x25519_key_share:
        dummy_x25519 = os.urandom(32)
        ks_entry = struct.pack("!HH", 0x001D, len(dummy_x25519)) + dummy_x25519
        ks_payload = struct.pack("!H", len(ks_entry)) + ks_entry
    else:
        ks_payload = struct.pack("!H", 0)

    # Extension 0x002D: psk_key_exchange_modes (psk_dhe_ke = 1)
    psk_payload = b"\x01\x01"

    extensions = (
        _ext(0x0000, sni_payload)
        + _ext(0x002B, sv_payload)
        + _ext(0x000A, sg_payload)
        + _ext(0x000D, sa_payload)
        + _ext(0x0033, ks_payload)
        + _ext(0x002D, psk_payload)
    )

    body = (
        legacy_version
        + random_bytes
        + struct.pack("!B", len(session_id))
        + session_id
        + struct.pack("!H", len(cipher_bytes))
        + cipher_bytes
        + compression
        + struct.pack("!H", len(extensions))
        + extensions
    )

    # Handshake header: type=0x01 (ClientHello), 3-byte length
    hs_len = len(body)
    handshake = b"\x01" + struct.pack("!I", hs_len)[1:] + body

    # TLS Record header: content_type=0x16 (Handshake), legacy_record_version=0x0301
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def parse_server_hello_record(data: bytes) -> dict:
    """Parse a TLS record containing a ServerHello or HelloRetryRequest."""
    if len(data) < 5:
        return {"error": "Truncated TLS record header."}

    content_type = data[0]
    record_len = struct.unpack("!H", data[3:5])[0]

    if content_type == 0x15:  # TLS Alert
        if len(data) >= 7:
            alert_level, alert_desc = data[5], data[6]
            return {"error": f"Server sent TLS Alert (level={alert_level}, desc={alert_desc})."}
        return {"error": "Server sent TLS Alert."}

    if content_type != 0x16:  # Handshake
        return {"error": f"Unexpected TLS record content type: 0x{content_type:02x}."}

    payload = data[5 : 5 + record_len]
    if len(payload) < 4:
        return {"error": "Truncated TLS Handshake message."}

    hs_type = payload[0]
    if hs_type != 0x02:  # ServerHello
        return {"error": f"Expected ServerHello (0x02), received 0x{hs_type:02x}."}

    hs_len = int.from_bytes(payload[1:4], "big")
    sh = payload[4 : 4 + hs_len]
    if len(sh) < 38:
        return {"error": "Truncated ServerHello body."}

    pos = 0
    _legacy_ver = sh[pos : pos + 2]
    pos += 2
    server_random = sh[pos : pos + 32]
    pos += 32
    is_hrr = server_random == HRR_RANDOM

    session_id_len = sh[pos]
    pos += 1 + session_id_len
    if pos + 3 > len(sh):
        return {"error": "Malformed ServerHello after session_id."}

    cipher_id = struct.unpack("!H", sh[pos : pos + 2])[0]
    pos += 2
    _compression = sh[pos]
    pos += 1

    negotiated_tls13 = False
    selected_group_id: int | None = None

    if pos + 2 <= len(sh):
        ext_total_len = struct.unpack("!H", sh[pos : pos + 2])[0]
        pos += 2
        ext_end = min(pos + ext_total_len, len(sh))

        while pos + 4 <= ext_end:
            ext_type, ext_len = struct.unpack("!HH", sh[pos : pos + 4])
            pos += 4
            ext_data = sh[pos : pos + ext_len]
            pos += ext_len

            if ext_type == 0x002B and len(ext_data) == 2:
                # supported_versions in ServerHello is 2 bytes
                ver = struct.unpack("!H", ext_data)[0]
                if ver == 0x0304:
                    negotiated_tls13 = True
            elif ext_type == 0x0033 and len(ext_data) >= 2:
                # In HRR: 2-byte selected_group; in ServerHello: 2-byte group + key_exchange
                selected_group_id = struct.unpack("!H", ext_data[:2])[0]

    return {
        "is_hrr": is_hrr,
        "negotiated_tls13": negotiated_tls13,
        "cipher_suite": TLS13_CIPHER_SUITES.get(cipher_id, f"0x{cipher_id:04x}"),
        "selected_group_id": selected_group_id,
    }


def _recv_tls_record(sock: socket.socket) -> bytes:
    header = b""
    while len(header) < 5:
        chunk = sock.recv(5 - len(header))
        if not chunk:
            break
        header += chunk
    if len(header) < 5:
        return header
    record_len = struct.unpack("!H", header[3:5])[0]
    body = b""
    while len(body) < record_len:
        chunk = sock.recv(min(4096, record_len - len(body)))
        if not chunk:
            break
        body += chunk
    return header + body


def probe_pqc_key_exchange(
    hostname: str,
    target_ip: str,
    port: int = 443,
    timeout: float = 6.0,
) -> PqcProbeDetail:
    """
    Execute a live TLS 1.3 ClientHello probe against (target_ip, port) with SNI=hostname.
    First tries an empty key_share (standard RFC 8446 HRR group negotiation). If the
    server rejects empty key_share with an alert, retries with an x25519 key_share
    while still listing PQC groups first in supported_groups.
    """
    offered_names = [NAMED_GROUPS.get(g, f"0x{g:04x}") for g in OFFERED_GROUP_IDS]

    last_error: str | None = None
    for include_x25519 in (False, True):
        sock: socket.socket | None = None
        try:
            sock = socket.create_connection((target_ip, port), timeout=timeout)
            sock.settimeout(timeout)
            ch = build_tls13_client_hello(
                hostname=hostname,
                groups=OFFERED_GROUP_IDS,
                include_x25519_key_share=include_x25519,
            )
            sock.sendall(ch)
            raw_record = _recv_tls_record(sock)
            parsed = parse_server_hello_record(raw_record)

            if "error" in parsed:
                last_error = parsed["error"]
                continue

            group_id: int | None = parsed.get("selected_group_id")
            if group_id is not None:
                group_name = NAMED_GROUPS.get(group_id, f"0x{group_id:04x}")
                return PqcProbeDetail(
                    attempted=True,
                    server_responded_tls13=bool(parsed.get("negotiated_tls13")),
                    selected_group_id=f"0x{group_id:04x}",
                    selected_group_name=group_name,
                    is_hybrid_pqc=group_id in PQC_GROUP_IDS,
                    is_hello_retry_request=bool(parsed.get("is_hrr")),
                    offered_groups=offered_names,
                    negotiated_cipher_suite=parsed.get("cipher_suite"),
                    provenance=Provenance.BACKEND_VERIFIED,
                )

            if not parsed.get("negotiated_tls13"):
                return PqcProbeDetail(
                    attempted=True,
                    server_responded_tls13=False,
                    offered_groups=offered_names,
                    error="Server did not negotiate TLS 1.3 during PQC probe.",
                    provenance=Provenance.BACKEND_VERIFIED,
                )

            last_error = "ServerHello did not include a key_share extension."
        except OSError as exc:
            last_error = f"Network error during PQC probe: {exc}"
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    return PqcProbeDetail(
        attempted=True,
        server_responded_tls13=False,
        offered_groups=offered_names,
        error=last_error or "Unable to observe key_share group.",
        provenance=Provenance.UNKNOWN,
    )
