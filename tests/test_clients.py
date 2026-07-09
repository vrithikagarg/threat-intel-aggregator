from unittest.mock import MagicMock, patch

import requests

from ioc_aggregator.clients.abuseipdb import AbuseIPDBClient
from ioc_aggregator.clients.mock import MockAbuseIPDBClient, MockOTXClient
from ioc_aggregator.clients.otx import OTXClient


def test_abuseipdb_client_with_no_key_returns_error_result():
    client = AbuseIPDBClient(api_key="")
    result = client.lookup("8.8.8.8")
    assert result.error is not None
    assert result.abuse_confidence_score == 0


@patch("ioc_aggregator.clients.abuseipdb.requests.get")
def test_abuseipdb_client_parses_successful_response(mock_get):
    mock_resp = MagicMock()
    mock_resp.json.return_value = {
        "data": {
            "abuseConfidenceScore": 88,
            "totalReports": 20,
            "numDistinctUsers": 7,
            "countryCode": "RU",
            "isp": "Bad ISP",
            "domain": "bad.example",
            "isTor": True,
            "lastReportedAt": "2026-01-01T00:00:00+00:00",
        }
    }
    mock_resp.raise_for_status.return_value = None
    mock_get.return_value = mock_resp

    client = AbuseIPDBClient(api_key="fake-key")
    result = client.lookup("1.2.3.4")

    assert result.abuse_confidence_score == 88
    assert result.country_code == "RU"
    assert result.is_tor is True
    assert result.error is None


@patch("ioc_aggregator.clients.abuseipdb.requests.get")
def test_abuseipdb_client_handles_network_error(mock_get):
    mock_get.side_effect = requests.exceptions.ConnectionError("boom")

    client = AbuseIPDBClient(api_key="fake-key")
    result = client.lookup("1.2.3.4")

    assert result.error is not None
    assert "boom" in result.error


def test_otx_client_with_no_key_returns_error_result():
    client = OTXClient(api_key="")
    result = client.lookup("8.8.8.8")
    assert result.error is not None
    assert result.pulse_count == 0


@patch("ioc_aggregator.clients.otx.requests.get")
def test_otx_client_parses_successful_response(mock_get):
    mock_resp = MagicMock()
    mock_resp.json.return_value = {
        "pulse_info": {
            "count": 3,
            "pulses": [{"name": "Botnet C2"}, {"name": "Phishing infra"}],
        },
        "country_name": "Germany",
        "asn": "AS12345",
        "reputation": -10,
    }
    mock_resp.raise_for_status.return_value = None
    mock_get.return_value = mock_resp

    client = OTXClient(api_key="fake-key")
    result = client.lookup("1.2.3.4")

    assert result.pulse_count == 3
    assert "Botnet C2" in result.pulse_names
    assert result.error is None


def test_mock_clients_are_deterministic():
    a1 = MockAbuseIPDBClient().lookup("8.8.8.8")
    a2 = MockAbuseIPDBClient().lookup("8.8.8.8")
    assert a1.abuse_confidence_score == a2.abuse_confidence_score

    o1 = MockOTXClient().lookup("8.8.8.8")
    o2 = MockOTXClient().lookup("8.8.8.8")
    assert o1.pulse_count == o2.pulse_count


def test_mock_clients_flag_seeded_malicious_ip_as_high_risk():
    result = MockAbuseIPDBClient().lookup("185.220.101.1")
    assert result.abuse_confidence_score >= 75
