"""
scoring.py
----------
Combines AbuseIPDB and OTX results into a single risk verdict.

Verdict logic (mirrors real-world SOC triage heuristics):

    MALICIOUS   if AbuseIPDB confidence score >= MALICIOUS_ABUSE_SCORE
                OR OTX pulse count       >= MALICIOUS_OTX_PULSE_COUNT

    SUSPICIOUS  if AbuseIPDB confidence score >= SUSPICIOUS_ABUSE_SCORE
                OR OTX pulse count       >= SUSPICIOUS_OTX_PULSE_COUNT
                OR the IP is a known Tor exit node

    CLEAN       otherwise

A numeric composite_score (0-100) is also produced so results can be
sorted by severity even within the same verdict bucket.
"""

from dataclasses import dataclass
from typing import Optional

from ioc_aggregator.clients.abuseipdb import AbuseIPDBResult
from ioc_aggregator.clients.otx import OTXResult
from ioc_aggregator.config import Config

MALICIOUS = "malicious"
SUSPICIOUS = "suspicious"
CLEAN = "clean"
UNKNOWN = "unknown"  # both feeds errored out / no data available


@dataclass
class IOCVerdict:
    ip: str
    verdict: str
    composite_score: int
    abuse_confidence_score: int
    total_reports: int
    otx_pulse_count: int
    country: Optional[str]
    isp: Optional[str]
    is_tor: bool
    top_otx_pulses: str
    notes: str


def score_ip(ip: str, abuse: AbuseIPDBResult, otx: OTXResult) -> IOCVerdict:
    errors = []
    if abuse.error:
        errors.append(abuse.error)
    if otx.error:
        errors.append(otx.error)

    # Composite score: weight AbuseIPDB's 0-100 confidence score most
    # heavily, and add a bounded contribution from OTX pulse activity.
    otx_contribution = min(otx.pulse_count * 8, 40)
    composite = min(100, round(abuse.abuse_confidence_score * 0.75 + otx_contribution * 0.25 * 2.5))

    if abuse.error and otx.error:
        verdict = UNKNOWN
    elif (
        abuse.abuse_confidence_score >= Config.MALICIOUS_ABUSE_SCORE
        or otx.pulse_count >= Config.MALICIOUS_OTX_PULSE_COUNT
    ):
        verdict = MALICIOUS
    elif (
        abuse.abuse_confidence_score >= Config.SUSPICIOUS_ABUSE_SCORE
        or otx.pulse_count >= Config.SUSPICIOUS_OTX_PULSE_COUNT
        or abuse.is_tor
    ):
        verdict = SUSPICIOUS
    else:
        verdict = CLEAN

    return IOCVerdict(
        ip=ip,
        verdict=verdict,
        composite_score=composite,
        abuse_confidence_score=abuse.abuse_confidence_score,
        total_reports=abuse.total_reports,
        otx_pulse_count=otx.pulse_count,
        country=abuse.country_code or otx.country,
        isp=abuse.isp,
        is_tor=abuse.is_tor,
        top_otx_pulses="; ".join(otx.pulse_names) if otx.pulse_names else "",
        notes="; ".join(errors) if errors else "",
    )
