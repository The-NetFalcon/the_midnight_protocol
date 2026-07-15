"""
Command-line entrypoint for DPI.

Example:
    python3 -m dpi.cli --pcap sample.pcap --out-dir ./out
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ingestion.pcap_importer import PcapImporter
from dpi.dpi_engine import DPIEngine


def main():
    parser = argparse.ArgumentParser(description="Deep packet inspection over a PCAP file")
    parser.add_argument("--pcap", required=True, help="Path to a PCAP/PCAPNG file")
    parser.add_argument("--out-dir", default="./out", help="Directory to write decoded.jsonl")
    args = parser.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    out_path = os.path.join(args.out_dir, "decoded.jsonl")

    importer = PcapImporter(args.pcap)
    engine = DPIEngine()

    counts = {"DNS": 0, "HTTP": 0, "SMTP": 0}
    tunneling_flags = 0

    with open(out_path, "w") as f:
        for record, raw_pkt in importer.iter_packets_with_raw():
            decoded = engine.process(raw_pkt, record.packet_id, record.app_protocol_guess)
            if decoded is None:
                continue
            counts[decoded.app_protocol] = counts.get(decoded.app_protocol, 0) + 1
            if decoded.dns and decoded.dns.suspected_tunneling:
                tunneling_flags += 1
            f.write(decoded.to_json() + "\n")

    print(f"[+] Decoded: {counts}", file=sys.stderr)
    if tunneling_flags:
        print(f"[!] {tunneling_flags} DNS query/queries flagged as possible tunneling", file=sys.stderr)
    print(f"[+] Output: {out_path}", file=sys.stderr)


if __name__ == "__main__":
    main()
