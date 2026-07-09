#!/usr/bin/env python3
"""
Entry point: python main.py --ip 8.8.8.8
             python main.py --input sample_data/sample_ips.txt
"""
import sys

from ioc_aggregator.cli import main

if __name__ == "__main__":
    sys.exit(main())
