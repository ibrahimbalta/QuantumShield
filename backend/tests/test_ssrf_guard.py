"""SSRF and target validation tests."""

import pytest

from app.scanner.ssrf_guard import TargetValidationError, normalize_hostname


@pytest.mark.parametrize(
    "bad_target",
    [
        "",
        "localhost",
        "http://localhost:8080/admin",
        "127.0.0.1",
        "169.254.169.254",
        "http://169.254.169.254/latest/meta-data/",
        "10.0.0.5",
        "192.168.1.10",
        "172.16.0.1",
        "metadata.google.internal",
        "printer.local",
        "not a domain!!",
    ],
)
def test_ssrf_blocks_private_and_invalid_targets(bad_target: str):
    with pytest.raises(TargetValidationError):
        normalize_hostname(bad_target)


def test_normalize_valid_domain_and_url():
    assert normalize_hostname("https://Example.COM/path?x=1") == "example.com"
    assert normalize_hostname("cloudflare.com.") == "cloudflare.com"
