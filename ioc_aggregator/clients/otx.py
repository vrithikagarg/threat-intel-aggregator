"""
clients/otx.py
----------------
Thin client around the AlienVault OTX "general" indicator endpoint for
IPv4 addresses.

Docs: https://otx.alienvault.com/api
"""

from dataclasses import dataclass, field
from typing import List, Optional

import requests

from ioc_aggregator.config import Config


@dataclass
class OTXResult:
    ip: str
    pulse_count: int
    pulse_names: List[str] = field(default_factory=list)
    country: Optional[str] = None
    asn: Optional[str] = None
    reputation: int = 0
    error: Optional[str] = None

    @classmethod
    def empty(cls, ip: str, error: str = None):
        return cls(ip=ip, pulse_count=0, pulse_names=[], error=error)


class OTXClient:
    def __init__(self, api_key: str = None, timeout: int = None):
        self.api_key = api_key if api_key is not None else Config.OTX_API_KEY
        self.timeout = timeout or Config.REQUEST_TIMEOUT_SECONDS

    def lookup(self, ip: str) -> OTXResult:
        """Query OTX for a single IP's general reputation/pulse data."""
        if not self.api_key:
            return OTXResult.empty(ip, error="No OTX API key configured")

        headers = {"X-OTX-API-KEY": self.api_key}
        url = f"{Config.OTX_BASE_URL}/{ip}/general"

        try:
            resp = requests.get(url, headers=headers, timeout=self.timeout)
            resp.raise_for_status()
            data = resp.json()

            pulse_info = data.get("pulse_info", {}) or {}
            pulses = pulse_info.get("pulses", []) or []

            return OTXResult(
                ip=ip,
                pulse_count=pulse_info.get("count", len(pulses)),
                pulse_names=[p.get("name", "unnamed") for p in pulses[:5]],
                country=data.get("country_name"),
                asn=data.get("asn"),
                reputation=data.get("reputation", 0) or 0,
            )
        except requests.exceptions.RequestException as exc:
            return OTXResult.empty(ip, error=f"OTX request failed: {exc}")
        except (KeyError, ValueError) as exc:
            return OTXResult.empty(ip, error=f"OTX response parse error: {exc}")
