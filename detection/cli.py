"""
Command-line entrypoint for detection.

Runs the full must-have pipeline in one pass: PCAP import -> DPI ->
signature matching -> beaconing analysis -> alerts.jsonl.

Example:
    python3 -m detection.cli --pcap sample.pcap --out-dir ./out
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ingestion.pcap_importer import PcapImporter
from dpi.dpi_engine import DPIEngine
from detection.signature_engine import SignatureEngine
from detection.beaconing import BeaconDetector


def main():
    parser = argparse.ArgumentParser(description="Signature + beaconing detection over a PCAP file")
    parser.add_argument("--pcap", required=True, help="Path to a PCAP/PCAPNG file")
    parser.add_argument("--out-dir", default="./out", help="Directory to write alerts.jsonl")
    parser.add_argument("--rules", default=None, help="Path to a custom rules.json (defaults to the bundled ruleset)")
    args = parser.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    alerts_path = os.path.join(args.out_dir, "alerts.jsonl")

    importer = PcapImporter(args.pcap)
    dpi = DPIEngine()
    sig_engine = SignatureEngine(rules_path=args.rules)
    beacon_detector = BeaconDetector()

    all_records = []
    alerts = []

    for record, raw_pkt in importer.iter_packets_with_raw():
        all_records.append(record)
        decoded = dpi.process(raw_pkt, record.packet_id, record.app_protocol_guess)
        alerts += sig_engine.check(record, decoded=decoded, raw_pkt=raw_pkt)

    alerts += beacon_detector.analyze(all_records)

    alerts.sort(key=lambda a: a.timestamp)

    with open(alerts_path, "w") as f:
        for alert in alerts:
            f.write(alert.to_json() + "\n")

    by_category = {}
    by_severity = {}
    for a in alerts:
        by_category[a.category] = by_category.get(a.category, 0) + 1
        by_severity[a.severity] = by_severity.get(a.severity, 0) + 1

    print(f"[+] {len(alerts)} alerts generated", file=sys.stderr)
    print(f"[+] By category: {by_category}", file=sys.stderr)
    print(f"[+] By severity: {by_severity}", file=sys.stderr)
    print(f"[+] Output: {alerts_path}", file=sys.stderr)


if __name__ == "__main__":
    main()
