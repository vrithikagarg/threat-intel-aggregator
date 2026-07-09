"""
aggregator.py
--------------
Orchestrates concurrent lookups across both threat feeds for one or
many IPs, and produces a list of IOCVerdict objects.
"""

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List

from ioc_aggregator.clients.abuseipdb import AbuseIPDBClient
from ioc_aggregator.clients.mock import MockAbuseIPDBClient, MockOTXClient
from ioc_aggregator.clients.otx import OTXClient
from ioc_aggregator.config import Config
from ioc_aggregator.scoring import IOCVerdict, score_ip


class IOCAggregator:
    def __init__(self, use_mock: bool = False, max_workers: int = None):
        """
        use_mock: if True (or if no API keys are configured), use the
                  deterministic mock clients instead of hitting the
                  real AbuseIPDB / OTX APIs. This lets the whole tool
                  be demoed and tested offline.
        """
        self.use_mock = use_mock or not Config.has_live_credentials()
        self.max_workers = max_workers or Config.MAX_WORKERS

        if self.use_mock:
            self.abuse_client = MockAbuseIPDBClient()
            self.otx_client = MockOTXClient()
        else:
            self.abuse_client = AbuseIPDBClient()
            self.otx_client = OTXClient()

    def _lookup_one(self, ip: str) -> IOCVerdict:
        # Query both feeds concurrently for this single IP.
        with ThreadPoolExecutor(max_workers=2) as pool:
            abuse_future = pool.submit(self.abuse_client.lookup, ip)
            otx_future = pool.submit(self.otx_client.lookup, ip)
            abuse_result = abuse_future.result()
            otx_result = otx_future.result()

        return score_ip(ip, abuse_result, otx_result)

    def lookup_many(self, ips: List[str]) -> List[IOCVerdict]:
        """Look up a batch of IPs concurrently, preserving input order."""
        results = {}
        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            future_to_ip = {pool.submit(self._lookup_one, ip): ip for ip in ips}
            for future in as_completed(future_to_ip):
                ip = future_to_ip[future]
                results[ip] = future.result()

        return [results[ip] for ip in ips]

    def lookup_single(self, ip: str) -> IOCVerdict:
        return self._lookup_one(ip)
