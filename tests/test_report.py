import csv
import os
import tempfile

from ioc_aggregator.scoring import IOCVerdict
from ioc_aggregator.report import summarize, write_csv_report


def make_verdict(ip, verdict, score):
    return IOCVerdict(
        ip=ip,
        verdict=verdict,
        composite_score=score,
        abuse_confidence_score=score,
        total_reports=0,
        otx_pulse_count=0,
        country="US",
        isp="Test ISP",
        is_tor=False,
        top_otx_pulses="",
        notes="",
    )


def test_write_csv_report_creates_file_with_expected_rows():
    verdicts = [
        make_verdict("1.1.1.1", "clean", 5),
        make_verdict("2.2.2.2", "malicious", 95),
        make_verdict("3.3.3.3", "suspicious", 40),
    ]

    with tempfile.TemporaryDirectory() as tmp:
        out_path = os.path.join(tmp, "report.csv")
        write_csv_report(verdicts, out_path)

        assert os.path.exists(out_path)

        with open(out_path) as f:
            rows = list(csv.DictReader(f))

        assert len(rows) == 3
        # Sorted worst-to-best: malicious, suspicious, clean
        assert rows[0]["ip"] == "2.2.2.2"
        assert rows[0]["verdict"] == "malicious"
        assert rows[1]["ip"] == "3.3.3.3"
        assert rows[2]["ip"] == "1.1.1.1"


def test_summarize_counts_each_verdict_bucket():
    verdicts = [
        make_verdict("1.1.1.1", "clean", 5),
        make_verdict("2.2.2.2", "clean", 3),
        make_verdict("3.3.3.3", "malicious", 95),
    ]
    summary = summarize(verdicts)
    assert "Total IPs scanned : 3" in summary
    assert "Malicious        : 1" in summary
    assert "Clean            : 2" in summary
