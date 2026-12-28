"""Lightweight pure-Python DNS CAA (RFC 8659, RRTYPE=257) lookup with graceful fallback."""

from __future__ import annotations

import os
import socket
import struct

from app.schemas import DnsCaaSummary, Provenance

CAA_RRTYPE = 257


def _encode_qname(domain: str) -> bytes:
    parts = [p for p in domain.strip(".").split(".") if p]
    out = bytearray()
    for part in parts:
        b = part.encode("ascii")
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def _skip_dns_name(packet: bytes, offset: int) -> int:
    while offset < len(packet):
        length = packet[offset]
        if length == 0:
            return offset + 1
        if (length & 0xC0) == 0xC0:
            return offset + 2
        offset += 1 + length
    return offset


def parse_caa_response(packet: bytes, expected_txid: int) -> list[str]:
    if len(packet) < 12:
        return []
    txid, _flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    if txid != expected_txid:
        return []

    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(packet, offset) + 4

    records: list[str] = []
    for _ in range(ancount):
        if offset >= len(packet):
            break
        offset = _skip_dns_name(packet, offset)
        if offset + 10 > len(packet):
            break
        rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        rdata = packet[offset : offset + rdlength]
        offset += rdlength

        if rtype == CAA_RRTYPE and len(rdata) >= 2:
            flags = rdata[0]
            tag_len = rdata[1]
            if 2 + tag_len <= len(rdata):
                tag = rdata[2 : 2 + tag_len].decode("ascii", errors="replace")
                val = rdata[2 + tag_len :].decode("utf-8", errors="replace")
                records.append(f"{flags} {tag} \"{val}\"")

    return records


def query_dns_caa(domain: str, timeout: float = 2.0, resolver: str = "1.1.1.1") -> DnsCaaSummary:
    """Query DNS CAA records for domain (and apex parent if subdomain has none)."""
    candidates = [domain.lower().strip(".")]
    labels = candidates[0].split(".")
    if len(labels) > 2:
        candidates.append(".".join(labels[-2:]))

    last_error: str | None = None
    for candidate in candidates:
        txid = int.from_bytes(os.urandom(2), "big")
        header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
        question = _encode_qname(candidate) + struct.pack("!HH", CAA_RRTYPE, 1)
        query = header + question

        sock: socket.socket | None = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)
            sock.sendto(query, (resolver, 53))
            resp, _ = sock.recvfrom(2048)
            records = parse_caa_response(resp, txid)
            if records:
                return DnsCaaSummary(
                    present=True,
                    records=records[:10],
                    queried_domain=candidate,
                    provenance=Provenance.BACKEND_VERIFIED,
                )
        except OSError as exc:
            last_error = str(exc)
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    if last_error:
        return DnsCaaSummary(
            present=False,
            records=[],
            queried_domain=candidates[0],
            error=last_error,
            provenance=Provenance.UNKNOWN,
        )

    return DnsCaaSummary(
        present=False,
        records=[],
        queried_domain=candidates[0],
        provenance=Provenance.BACKEND_VERIFIED,
    )
