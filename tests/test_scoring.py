from ioc_aggregator.clients.abuseipdb import AbuseIPDBResult
from ioc_aggregator.clients.otx import OTXResult
from ioc_aggregator.scoring import CLEAN, MALICIOUS, SUSPICIOUS, UNKNOWN, score_ip


def make_abuse(score=0, reports=0, is_tor=False, error=None):
    return AbuseIPDBResult(
        ip="1.2.3.4",
        abuse_confidence_score=score,
        total_reports=reports,
        num_distinct_users=0,
        country_code="US",
        isp="Test ISP",
        domain=None,
        is_tor=is_tor,
        last_reported_at=None,
        error=error,
    )


def make_otx(pulse_count=0, error=None):
    return OTXResult(
        ip="1.2.3.4",
        pulse_count=pulse_count,
        pulse_names=[f"pulse{i}" for i in range(pulse_count)],
        error=error,
    )


def test_high_abuse_score_is_malicious():
    v = score_ip("1.2.3.4", make_abuse(score=90, reports=50), make_otx(pulse_count=0))
    assert v.verdict == MALICIOUS


def test_high_pulse_count_is_malicious_even_with_low_abuse_score():
    v = score_ip("1.2.3.4", make_abuse(score=5), make_otx(pulse_count=6))
    assert v.verdict == MALICIOUS


def test_moderate_abuse_score_is_suspicious():
    v = score_ip("1.2.3.4", make_abuse(score=40), make_otx(pulse_count=0))
    assert v.verdict == SUSPICIOUS


def test_tor_exit_node_is_at_least_suspicious():
    v = score_ip("1.2.3.4", make_abuse(score=0, is_tor=True), make_otx(pulse_count=0))
    assert v.verdict == SUSPICIOUS


def test_low_everything_is_clean():
    v = score_ip("1.2.3.4", make_abuse(score=0), make_otx(pulse_count=0))
    assert v.verdict == CLEAN


def test_both_feeds_erroring_is_unknown():
    v = score_ip(
        "1.2.3.4",
        make_abuse(error="timeout"),
        make_otx(error="timeout"),
    )
    assert v.verdict == UNKNOWN
    assert "timeout" in v.notes


def test_composite_score_is_bounded_0_to_100():
    v = score_ip("1.2.3.4", make_abuse(score=100, reports=100), make_otx(pulse_count=20))
    assert 0 <= v.composite_score <= 100


def test_single_feed_error_does_not_force_unknown():
    # If AbuseIPDB fails but OTX succeeds with high pulse count, we
    # should still be able to reach a real verdict.
    v = score_ip("1.2.3.4", make_abuse(error="timeout"), make_otx(pulse_count=10))
    assert v.verdict == MALICIOUS
    assert "timeout" in v.notes
