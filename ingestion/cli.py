"""
Command-line entrypoint for the ingestion pipeline.

Examples:
    # Import a PCAP file, write normalized output + an evidence manifest
    python3 -m ingestion.cli --pcap sample.pcap --out-dir ./out --case-id CCB/AHM/2026/0042

    # Live-capture on an interface for 30 seconds (requires root)
    sudo python3 -m ingestion.cli --interface eth0 --timeout 30 --out-dir ./out
"""

import argparse
import json
import os
import sys

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from ingestion.pcap_importer import PcapImporter
    from ingestion.live_capture import LiveCapture
    from ingestion.flow_tracker import FlowTracker
    from ingestion.sinks import JSONLSink
    from ingestion.evidence import build_ingestion_manifest
else:
    from .pcap_importer import PcapImporter
    from .live_capture import LiveCapture
    from .flow_tracker import FlowTracker
    from .sinks import JSONLSink
    from .evidence import build_ingestion_manifest


def main():
    parser = argparse.ArgumentParser(description="Network forensics packet ingestion pipeline")
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--pcap", help="Path to a PCAP/PCAPNG file to import")
    src.add_argument("--interface", help="Network interface for live capture, e.g. eth0")

    parser.add_argument("--filter", help="BPF filter for live capture (e.g. 'tcp or udp port 53')")
    parser.add_argument("--timeout", type=float, default=None, help="Live capture duration in seconds")
    parser.add_argument("--count", type=int, default=0, help="Live capture packet count limit (0 = unlimited until timeout)")
    parser.add_argument("--out-dir", default="./ingestion_out", help="Directory to write output files")
    parser.add_argument("--case-id", default=None, help="Case number, for the evidence manifest")
    parser.add_argument("--investigator", default=None, help="Investigator name/badge, for the evidence manifest")
    args = parser.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    packets_path = os.path.join(args.out_dir, "packets.jsonl")
    flows_path = os.path.join(args.out_dir, "flows.jsonl")
    manifest_path = os.path.join(args.out_dir, "evidence_manifest.json")

    sink = JSONLSink(packets_path, flows_path)
    tracker = FlowTracker()

    file_hash = None
    packet_count = 0
    first_ts = last_ts = None

    if args.pcap:
        importer = PcapImporter(args.pcap)
        print(f"[+] Hashing source file for chain-of-custody: {args.pcap}", file=sys.stderr)
        file_hash = importer.file_hash()
        print(f"[+] SHA-256: {file_hash}", file=sys.stderr)

        print(f"[+] Importing packets from {args.pcap} ...", file=sys.stderr)
        for record in importer.iter_packets():
            sink.write_packet(record)
            tracker.update(record)
        packet_count = importer.packet_count
        first_ts, last_ts = importer.capture_window

    else:
        print(f"[+] Starting live capture on {args.interface} ...", file=sys.stderr)

        def _on_packet(record):
            nonlocal packet_count, first_ts, last_ts
            sink.write_packet(record)
            tracker.update(record)
            packet_count += 1
            if first_ts is None:
                first_ts = record.timestamp
            last_ts = record.timestamp

        capture = LiveCapture(interface=args.interface, bpf_filter=args.filter, on_packet=_on_packet)
        capture.start(count=args.count, timeout=args.timeout)

    for flow in tracker.get_flows():
        sink.write_flow(flow)
    sink.close()

    manifest = build_ingestion_manifest(
        source_path=args.pcap,
        packet_count=packet_count,
        first_ts=first_ts,
        last_ts=last_ts,
        file_hash=file_hash,
        case_id=args.case_id,
        investigator=args.investigator,
    )
    with open(manifest_path, "w") as f:
        json.dump(manifest, f, indent=2)

    print(f"\n[+] Done. {packet_count} packets, {len(tracker.get_flows())} flows.", file=sys.stderr)
    print(f"[+] Packets:  {packets_path}", file=sys.stderr)
    print(f"[+] Flows:    {flows_path}", file=sys.stderr)
    print(f"[+] Manifest: {manifest_path}", file=sys.stderr)


if __name__ == "__main__":
    main()
