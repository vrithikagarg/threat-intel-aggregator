"""
cli.py
------
Command-line entry point.

Usage:
    python main.py --ip 8.8.8.8
    python main.py --input sample_data/sample_ips.txt --output report.csv
    python main.py --input sample_data/sample_ips.txt --mock
"""

import argparse
import sys
import time

from ioc_aggregator.aggregator import IOCAggregator
from ioc_aggregator.config import Config
from ioc_aggregator.report import summarize, write_csv_report


def _read_ip_list(path: str):
    ips = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                ips.append(line)
    return ips


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ioc-aggregator",
        description="Aggregate IP reputation across AbuseIPDB and AlienVault OTX, "
        "and produce a single risk verdict per IP.",
    )
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--ip", help="A single IP address to check")
    target.add_argument(
        "--input", help="Path to a text file with one IP address per line"
    )

    parser.add_argument(
        "--output",
        default="output/ioc_report.csv",
        help="Path to write the CSV report (default: output/ioc_report.csv)",
    )
    parser.add_argument(
        "--mock",
        action="store_true",
        help="Force offline mock mode (no API keys / network calls required)",
    )
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    aggregator = IOCAggregator(use_mock=args.mock)

    if aggregator.use_mock:
        print("[i] Running in MOCK mode (no live API keys configured / --mock set).")
        print("    Set ABUSEIPDB_API_KEY and OTX_API_KEY env vars for live lookups.\n")

    start = time.time()

    if args.ip:
        verdicts = [aggregator.lookup_single(args.ip)]
    else:
        ips = _read_ip_list(args.input)
        if not ips:
            print(f"No IP addresses found in {args.input}", file=sys.stderr)
            return 1
        print(f"[i] Looking up {len(ips)} IP(s) across AbuseIPDB + OTX...")
        verdicts = aggregator.lookup_many(ips)

    elapsed = time.time() - start

    write_csv_report(verdicts, args.output)

    print(summarize(verdicts))
    print(f"\nElapsed: {elapsed:.2f}s")
    print(f"Report written to: {args.output}")

    for v in verdicts:
        if v.verdict in ("malicious", "suspicious"):
            print(
                f"  [{v.verdict.upper():10s}] {v.ip:16s} "
                f"score={v.composite_score:3d} country={v.country or '?'}"
            )

    return 0


if __name__ == "__main__":
    sys.exit(main())
