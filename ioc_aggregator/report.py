"""
report.py
---------
Writes a list of IOCVerdict objects to a structured CSV report, and
provides a plain-text summary for terminal output.
"""

import csv
from dataclasses import asdict
from typing import List

from ioc_aggregator.scoring import CLEAN, IOCVerdict, MALICIOUS, SUSPICIOUS, UNKNOWN

CSV_FIELDS = [
    "ip",
    "verdict",
    "composite_score",
    "abuse_confidence_score",
    "total_reports",
    "otx_pulse_count",
    "country",
    "isp",
    "is_tor",
    "top_otx_pulses",
    "notes",
]


def write_csv_report(verdicts: List[IOCVerdict], output_path: str) -> str:
    """Write verdicts to a CSV file, sorted worst-to-best. Returns the path."""
    severity_order = {MALICIOUS: 0, SUSPICIOUS: 1, UNKNOWN: 2, CLEAN: 3}
    sorted_verdicts = sorted(
        verdicts,
        key=lambda v: (severity_order.get(v.verdict, 9), -v.composite_score),
    )

    with open(output_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for v in sorted_verdicts:
            writer.writerow(asdict(v))

    return output_path


def summarize(verdicts: List[IOCVerdict]) -> str:
    """Return a short human-readable summary for terminal output."""
    counts = {MALICIOUS: 0, SUSPICIOUS: 0, CLEAN: 0, UNKNOWN: 0}
    for v in verdicts:
        counts[v.verdict] = counts.get(v.verdict, 0) + 1

    lines = [
        f"Total IPs scanned : {len(verdicts)}",
        f"  Malicious        : {counts[MALICIOUS]}",
        f"  Suspicious       : {counts[SUSPICIOUS]}",
        f"  Clean            : {counts[CLEAN]}",
        f"  Unknown/errors   : {counts[UNKNOWN]}",
    ]
    return "\n".join(lines)
