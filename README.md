# Threat Intelligence Feed Aggregator — IOC Analysis Tool

A Python tool that automates IP reputation lookups by querying **AbuseIPDB**
and **AlienVault OTX** simultaneously, then applies a risk-scoring engine to
classify each IP as `malicious`, `suspicious`, or `clean`. Results are
exported as a structured CSV report.

Built to simulate real SOC triage workflows: instead of manually pivoting
between multiple threat intel portals for every IOC (10–15 minutes per IP),
this tool checks both feeds concurrently and gives a verdict in seconds.

## Features

- **Multi-feed aggregation** — queries AbuseIPDB and AlienVault OTX in
  parallel per IP (`ThreadPoolExecutor`), and processes a whole batch of IPs
  concurrently too.
- **Risk-scoring engine** — combines AbuseIPDB's abuse confidence score and
  report volume with OTX's threat-pulse activity into one composite score
  (0–100) and a `malicious` / `suspicious` / `clean` verdict.
- **CSV reporting** — structured report with reputation scores, country,
  ISP, Tor status, and matching threat pulses, sorted worst-to-best.
- **Offline mock mode** — runs (and is fully testable) with zero API keys or
  network access, using deterministic fake feed data. Great for demos,
  interviews, and CI.
- **20 unit tests** covering scoring logic, CSV export, API clients (mocked
  HTTP), and the aggregation pipeline.

## Architecture

```
threat-intel-aggregator/
├── main.py                      # CLI entry point
├── ioc_aggregator/
│   ├── config.py                 # env-based config (API keys, thresholds)
│   ├── clients/
│   │   ├── abuseipdb.py          # AbuseIPDB API client
│   │   ├── otx.py                # AlienVault OTX API client
│   │   └── mock.py               # deterministic offline clients
│   ├── aggregator.py             # concurrent orchestration across feeds
│   ├── scoring.py                # risk verdict / composite score logic
│   ├── report.py                 # CSV export + terminal summary
│   └── cli.py                    # argparse CLI
├── tests/                        # pytest unit tests (20 tests)
├── sample_data/sample_ips.txt    # demo IP list
└── output/                       # generated CSV reports land here
```

**Data flow:** `cli.py` reads IP(s) → `IOCAggregator` fans each IP out to
both API clients concurrently → `scoring.score_ip()` turns the two raw
results into one `IOCVerdict` → `report.py` writes the CSV and prints a
terminal summary.

## Setup

```bash
cd threat-intel-aggregator
pip install -r requirements.txt
```

### Live API mode (optional)

Get free API keys:
- AbuseIPDB: https://www.abuseipdb.com/account/api
- AlienVault OTX: https://otx.alienvault.com/api

```bash
cp .env.example .env
# then edit .env and paste in your keys
```

If no keys are configured, the tool automatically runs in **mock mode** —
no setup required to try it out.

## Usage

Check a single IP:
```bash
python main.py --ip 8.8.8.8
```

Check a batch of IPs from a file:
```bash
python main.py --input sample_data/sample_ips.txt --output output/ioc_report.csv
```

Force offline demo mode even if you have API keys configured:
```bash
python main.py --input sample_data/sample_ips.txt --mock
```

### Example output

```
[i] Looking up 7 IP(s) across AbuseIPDB + OTX...
Total IPs scanned : 7
  Malicious        : 2
  Suspicious       : 3
  Clean            : 2
  Unknown/errors   : 0

Elapsed: 1.84s
Report written to: output/ioc_report.csv
  [MALICIOUS ] 185.220.101.1    score= 94 country=DE
  [MALICIOUS ] 45.155.205.233   score= 91 country=NL
  [SUSPICIOUS] 91.219.236.18    score= 44 country=RU
```

## Running the tests

```bash
PYTHONPATH=. pytest tests/ -v
```

## Risk-scoring logic

| Verdict      | Condition                                                                 |
|--------------|-----------------------------------------------------------------------------|
| `malicious`  | AbuseIPDB confidence score ≥ 75, **or** OTX pulse count ≥ 5                 |
| `suspicious` | AbuseIPDB confidence score ≥ 25, **or** OTX pulse count ≥ 1, **or** Tor exit node |
| `clean`      | None of the above                                                           |
| `unknown`    | Both feeds failed to respond (network/API error)                            |

Thresholds are configurable in `ioc_aggregator/config.py`.

## Possible extensions

- Add VirusTotal or Shodan as a third feed
- Cache results (SQLite) to avoid re-querying the same IP within N hours
- Rate-limit-aware retry/backoff for high-volume batches
- Slack/email alerting when a `malicious` verdict is found
