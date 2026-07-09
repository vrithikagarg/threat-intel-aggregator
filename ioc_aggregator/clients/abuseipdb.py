"""
clients/abuseipdb.py
---------------------
Thin client around the AbuseIPDB "check" endpoint.

Docs: https://docs.abuseipdb.com/#check-endpoint
"""

from dataclasses import dataclass
from typing import Optional

import requests

from ioc_aggregator.config import Config


@dataclass
class AbuseIPDBResult:
    ip: str
    abuse_confidence_score: int
    total_reports: int
    num_distinct_users: int
    country_code: Optional[str]
    isp: Optional[str]
    domain: Optional[str]
    is_tor: bool
    last_reported_at: Optional[str]
    error: Optional[str] = None

    @classmethod
    def empty(cls, ip: str, error: str = None):
        return cls(
            ip=ip,
            abuse_confidence_score=0,
            total_reports=0,
            num_distinct_users=0,
            country_code=None,
            isp=None,
            domain=None,
            is_tor=False,
            last_reported_at=None,
            error=error,
        )


class AbuseIPDBClient:
    def __init__(self, api_key: str = None, timeout: int = None):
        self.api_key = api_key if api_key is not None else Config.ABUSEIPDB_API_KEY
        self.timeout = timeout or Config.REQUEST_TIMEOUT_SECONDS

    def lookup(self, ip: str) -> AbuseIPDBResult:
        """Query AbuseIPDB for a single IP's reputation."""
        if not self.api_key:
            return AbuseIPDBResult.empty(ip, error="No AbuseIPDB API key configured")

        headers = {"Key": self.api_key, "Accept": "application/json"}
        params = {"ipAddress": ip, "maxAgeInDays": Config.ABUSEIPDB_MAX_AGE_DAYS}

        try:
            resp = requests.get(
                Config.ABUSEIPDB_BASE_URL,
                headers=headers,
                params=params,
                timeout=self.timeout,
            )
            resp.raise_for_status()
            data = resp.json().get("data", {})
            return AbuseIPDBResult(
                ip=ip,
                abuse_confidence_score=data.get("abuseConfidenceScore", 0),
                total_reports=data.get("totalReports", 0),
                num_distinct_users=data.get("numDistinctUsers", 0),
                country_code=data.get("countryCode"),
                isp=data.get("isp"),
                domain=data.get("domain"),
                is_tor=data.get("isTor", False),
                last_reported_at=data.get("lastReportedAt"),
            )
        except requests.exceptions.RequestException as exc:
            return AbuseIPDBResult.empty(ip, error=f"AbuseIPDB request failed: {exc}")
        except (KeyError, ValueError) as exc:
            return AbuseIPDBResult.empty(ip, error=f"AbuseIPDB response parse error: {exc}")
