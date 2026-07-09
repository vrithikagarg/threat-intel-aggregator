"""
config.py
---------
Centralized configuration for the IOC aggregator.

API keys are read from environment variables so that credentials are
never hard-coded or committed to source control:

    ABUSEIPDB_API_KEY   - key for https://www.abuseipdb.com/account/api
    OTX_API_KEY          - key for https://otx.alienvault.com/api

A `.env` file (see .env.example) can be used locally with python-dotenv,
or the variables can be exported directly in your shell / CI secrets.
"""

import os

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    # python-dotenv is optional; if it's not installed we just rely on
    # variables already present in the environment.
    pass


class Config:
    ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
    OTX_API_KEY = os.getenv("OTX_API_KEY", "")

    ABUSEIPDB_BASE_URL = "https://api.abuseipdb.com/api/v2/check"
    OTX_BASE_URL = "https://otx.alienvault.com/api/v1/indicators/IPv4"

    # AbuseIPDB "maxAgeInDays" parameter - how far back to look at reports
    ABUSEIPDB_MAX_AGE_DAYS = 90

    # Network settings
    REQUEST_TIMEOUT_SECONDS = 10
    MAX_WORKERS = 8  # thread pool size for concurrent IOC lookups

    # Risk scoring thresholds (see scoring.py for how these are used)
    MALICIOUS_ABUSE_SCORE = 75
    SUSPICIOUS_ABUSE_SCORE = 25
    MALICIOUS_OTX_PULSE_COUNT = 5
    SUSPICIOUS_OTX_PULSE_COUNT = 1

    @classmethod
    def has_live_credentials(cls) -> bool:
        """True if at least one real API key is configured."""
        return bool(cls.ABUSEIPDB_API_KEY or cls.OTX_API_KEY)
