"""
clients/mock.py
-----------------
Deterministic mock clients so the whole pipeline (scoring, CSV export,
CLI) can be demoed and tested without real API keys or network access.

The "fake" reputation data is derived deterministically from a hash of
the IP address, so the same IP always produces the same mock result --
useful for reproducible demos and unit tests.
"""

import hashlib

from ioc_aggregator.clients.abuseipdb import AbuseIPDBResult
from ioc_aggregator.clients.otx import OTXResult

# A handful of "known bad" IPs so demo runs have a mix of verdicts
_SEEDED_MALICIOUS = {"185.220.101.1", "45.155.205.233", "193.34.212.10"}
_SEEDED_SUSPICIOUS = {"91.219.236.18", "198.98.51.100"}


def _ip_hash_int(ip: str) -> int:
    return int(hashlib.sha256(ip.encode()).hexdigest(), 16)


class MockAbuseIPDBClient:
    """Drop-in replacement for AbuseIPDBClient that returns fake data."""

    def __init__(self, *args, **kwargs):
        pass

    def lookup(self, ip: str) -> AbuseIPDBResult:
        h = _ip_hash_int(ip)

        if ip in _SEEDED_MALICIOUS:
            score, reports = 92, 47
        elif ip in _SEEDED_SUSPICIOUS:
            score, reports = 45, 8
        else:
            score = h % 20  # mostly clean IPs, score 0-19
            reports = score % 4

        countries = ["US", "CN", "RU", "NL", "DE", "BR", "IN"]
        return AbuseIPDBResult(
            ip=ip,
            abuse_confidence_score=score,
            total_reports=reports,
            num_distinct_users=max(1, reports // 3),
            country_code=countries[h % len(countries)],
            isp="Mock ISP Networks",
            domain="example-mock.net",
            is_tor=(h % 17 == 0),
            last_reported_at="2026-06-01T00:00:00+00:00" if reports else None,
        )


class MockOTXClient:
    """Drop-in replacement for OTXClient that returns fake data."""

    def __init__(self, *args, **kwargs):
        pass

    def lookup(self, ip: str) -> OTXResult:
        h = _ip_hash_int(ip)

        if ip in _SEEDED_MALICIOUS:
            count = 9
        elif ip in _SEEDED_SUSPICIOUS:
            count = 2
        else:
            count = h % 3  # 0, 1, or 2

        pulse_names = [f"Mock Threat Pulse #{i+1}" for i in range(min(count, 5))]
        return OTXResult(
            ip=ip,
            pulse_count=count,
            pulse_names=pulse_names,
            country="Unknown",
            asn=f"AS{h % 65535}",
            reputation=-count * 5,
        )
