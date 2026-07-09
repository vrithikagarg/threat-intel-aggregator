from ioc_aggregator.aggregator import IOCAggregator


def test_aggregator_uses_mock_mode_when_no_keys_configured():
    agg = IOCAggregator()
    assert agg.use_mock is True


def test_lookup_many_preserves_input_order_and_returns_all_ips():
    agg = IOCAggregator(use_mock=True)
    ips = ["8.8.8.8", "1.1.1.1", "185.220.101.1"]
    verdicts = agg.lookup_many(ips)

    assert [v.ip for v in verdicts] == ips
    assert len(verdicts) == 3


def test_lookup_single_returns_a_verdict():
    agg = IOCAggregator(use_mock=True)
    v = agg.lookup_single("185.220.101.1")
    assert v.ip == "185.220.101.1"
    assert v.verdict == "malicious"
