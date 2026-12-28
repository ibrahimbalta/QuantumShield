"""Unit tests for RFC 8446 TLS 1.3 PQC ClientHello builder and ServerHello/HRR parser."""

import struct

from app.scanner.pqc_probe import (
    HRR_RANDOM,
    NAMED_GROUPS,
    PQC_GROUP_IDS,
    build_tls13_client_hello,
    parse_server_hello_record,
)


def _make_server_hello_record(
    *,
    is_hrr: bool,
    tls13: bool,
    selected_group: int | None,
    cipher_id: int = 0x1302,
) -> bytes:
    random_bytes = HRR_RANDOM if is_hrr else b"\x11" * 32
    exts = b""
    if tls13:
        exts += struct.pack("!HHH", 0x002B, 2, 0x0304)
    if selected_group is not None:
        if is_hrr:
            exts += struct.pack("!HHH", 0x0033, 2, selected_group)
        else:
            key_data = b"\x22" * 32
            ks_val = struct.pack("!HH", selected_group, len(key_data)) + key_data
            exts += struct.pack("!HH", 0x0033, len(ks_val)) + ks_val

    body = (
        b"\x03\x03"
        + random_bytes
        + b"\x00"
        + struct.pack("!H", cipher_id)
        + b"\x00"
        + struct.pack("!H", len(exts))
        + exts
    )
    handshake = b"\x02" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x03" + struct.pack("!H", len(handshake)) + handshake


def test_build_client_hello_contains_sni_and_mlkem():
    record = build_tls13_client_hello("example.com")
    assert record[0] == 0x16
    assert b"example.com" in record
    assert struct.pack("!H", 0x11EC) in record  # X25519MLKEM768


def test_parse_hrr_with_x25519mlkem768():
    rec = _make_server_hello_record(is_hrr=True, tls13=True, selected_group=0x11EC)
    parsed = parse_server_hello_record(rec)
    assert parsed["is_hrr"] is True
    assert parsed["negotiated_tls13"] is True
    assert parsed["selected_group_id"] == 0x11EC
    assert NAMED_GROUPS[parsed["selected_group_id"]] == "X25519MLKEM768"
    assert parsed["selected_group_id"] in PQC_GROUP_IDS


def test_parse_classical_x25519_server_hello():
    rec = _make_server_hello_record(is_hrr=False, tls13=True, selected_group=0x001D)
    parsed = parse_server_hello_record(rec)
    assert parsed["is_hrr"] is False
    assert parsed["negotiated_tls13"] is True
    assert parsed["selected_group_id"] == 0x001D
    assert parsed["selected_group_id"] not in PQC_GROUP_IDS


def test_parse_tls_alert_returns_error():
    alert_record = b"\x15\x03\x03\x00\x02\x02\x28"  # fatal handshake_failure
    parsed = parse_server_hello_record(alert_record)
    assert "error" in parsed
    assert "Alert" in parsed["error"]
