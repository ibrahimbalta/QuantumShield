"""SSRF, DNS-rebinding, and target validation guard for authorized TLS scanning."""

from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlparse

from app.config import get_settings

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
}

CLOUD_METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("fd00:ec2::254"),
}


class TargetValidationError(ValueError):
    """Raised when a scan target is invalid or blocked by SSRF policy."""


def normalize_hostname(raw_input: str) -> str:
    """Extract and normalize a clean lowercase hostname from domain or URL input."""
    cleaned = raw_input.strip()
    if not cleaned:
        raise TargetValidationError("Target domain cannot be empty.")

    if "://" in cleaned:
        parsed = urlparse(cleaned)
        host = parsed.hostname or ""
    else:
        host = cleaned.split("/")[0].split(":")[0]

    host = host.strip().rstrip(".").lower()
    if not host:
        raise TargetValidationError("Could not parse a valid hostname.")

    if host in BLOCKED_HOSTNAMES or host.endswith(".local") or host.endswith(".internal"):
        raise TargetValidationError(f"Scanning internal or reserved hostname '{host}' is blocked.")

    # Check if host is a literal IP address and validate it against SSRF policy
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        _validate_ip(ip_obj)
        return str(ip_obj)

    if not DOMAIN_RE.match(host):
        raise TargetValidationError(f"Invalid domain name: '{host}'.")

    return host


def _validate_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    settings = get_settings()
    if ip_obj in CLOUD_METADATA_IPS:
        raise TargetValidationError("Cloud metadata endpoints are strictly forbidden.")

    if settings.allow_private_targets:
        return

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        raise TargetValidationError(
            f"Target IP {ip_obj} is non-public (private/loopback/link-local) and blocked by SSRF protection."
        )


def resolve_and_validate_target(raw_domain: str, port: int = 443) -> tuple[str, str]:
    """
    Normalize hostname, resolve DNS, validate EVERY returned IP against SSRF policy,
    and return (hostname, safe_ip) to pin the connection and mitigate DNS rebinding.
    """
    hostname = normalize_hostname(raw_domain)

    try:
        addr_infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise TargetValidationError(f"DNS resolution failed for '{hostname}': {exc}") from exc

    if not addr_infos:
        raise TargetValidationError(f"No IP addresses resolved for '{hostname}'.")

    validated_ips: list[str] = []
    for _family, _socktype, _proto, _canonname, sockaddr in addr_infos:
        ip_str = sockaddr[0]
        ip_obj = ipaddress.ip_address(ip_str)
        _validate_ip(ip_obj)
        if ip_str not in validated_ips:
            validated_ips.append(ip_str)

    # Prefer IPv4 when available for broader local network compatibility
    ipv4_candidates = [ip for ip in validated_ips if "." in ip]
    chosen_ip = ipv4_candidates[0] if ipv4_candidates else validated_ips[0]
    return hostname, chosen_ip
