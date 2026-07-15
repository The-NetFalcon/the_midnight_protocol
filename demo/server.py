"""
Live demo server for judges.

Replays a real PCAP file through the actual ingestion -> DPI ->
signature/beaconing pipeline (no mock data), paced to look like a live
capture, and streams events to the dashboard over Server-Sent Events.

Runs fully offline — no CDN, no external services — since venue wifi at
a competition can't be relied on.

Usage:
    python3 server.py [--pcap ../sample.pcap] [--port 5000]
    then open http://localhost:5000 in a browser.
"""

import argparse
import json
import os
import queue
import sys
import threading
import time

from flask import Flask, Response, request, jsonify, send_from_directory

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ingestion.pcap_importer import PcapImporter
from ingestion.flow_tracker import FlowTracker
from dpi.dpi_engine import DPIEngine
from detection.signature_engine import SignatureEngine
from detection.beaconing import BeaconDetector

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")

app = Flask(__name__)

_state_lock = threading.Lock()
_generation = 0          # bumped on every reset so stale threads stop emitting
_event_queue: "queue.Queue" = queue.Queue()
_is_running = False
_case_info = {}


def _make_case_info(pcap_path: str) -> dict:
    importer = PcapImporter(pcap_path)
    file_hash = importer.file_hash()
    packet_count = 0
    for _ in importer.iter_packets():
        packet_count += 1
    return {
        "case_id": "CCB/AHM/2026/0042",
        "investigator": "Cyber Crime Branch — Ahmedabad",
        "source_file": os.path.basename(pcap_path),
        "source_sha256": file_hash,
        "packet_count": packet_count,
    }


def _replay(pcap_path: str, speed: float, generation: int):
    global _is_running
    importer = PcapImporter(pcap_path)
    dpi = DPIEngine()
    sig_engine = SignatureEngine()
    beacon_detector = BeaconDetector()
    tracker = FlowTracker()

    all_records = []
    packets_emitted = 0
    alert_counts = {"low": 0, "medium": 0, "high": 0, "critical": 0}
    alerts_total = 0

    base_delay = 0.22 / max(speed, 0.05)

    for record, raw_pkt in importer.iter_packets_with_raw():
        with _state_lock:
            if generation != _generation:
                return  # a reset happened; stop emitting from this stale run
        all_records.append(record)
        flow = tracker.update(record)
        decoded = dpi.process(raw_pkt, record.packet_id, record.app_protocol_guess)
        new_alerts = sig_engine.check(record, decoded=decoded, raw_pkt=raw_pkt)

        packets_emitted += 1
        _event_queue.put({
            "type": "packet",
            "packet_id": record.packet_id,
            "timestamp": record.timestamp,
            "src_ip": record.src_ip,
            "dst_ip": record.dst_ip,
            "src_port": record.src_port,
            "dst_port": record.dst_port,
            "protocol": record.transport_protocol,
            "app_protocol": decoded.app_protocol if decoded else record.app_protocol_guess,
            "length": record.length,
            "flow_id": flow.flow_id,
        })

        for alert in new_alerts:
            alerts_total += 1
            alert_counts[alert.severity] = alert_counts.get(alert.severity, 0) + 1
            _event_queue.put({"type": "alert", **alert.to_dict()})

        _event_queue.put({
            "type": "stats",
            "packets": packets_emitted,
            "flows": len(tracker.get_flows()),
            "alerts": alerts_total,
            "alert_counts": alert_counts,
        })

        time.sleep(base_delay * (0.6 + 0.8 * (record.packet_id % 3) / 2))  # slight organic variance

    # Beaconing needs the full packet set, so it's evaluated once ingestion finishes
    with _state_lock:
        if generation != _generation:
            return
    beacon_alerts = beacon_detector.analyze(all_records)
    for alert in beacon_alerts:
        alerts_total += 1
        alert_counts[alert.severity] = alert_counts.get(alert.severity, 0) + 1
        _event_queue.put({"type": "alert", **alert.to_dict()})
        _event_queue.put({
            "type": "stats",
            "packets": packets_emitted,
            "flows": len(tracker.get_flows()),
            "alerts": alerts_total,
            "alert_counts": alert_counts,
        })
        time.sleep(0.3)

    _event_queue.put({"type": "done"})
    with _state_lock:
        _is_running = False


@app.route("/")
def index():
    return send_from_directory(STATIC_DIR, "dashboard.html")


@app.route("/api/case-info")
def case_info():
    return jsonify(_case_info)


@app.route("/api/start", methods=["POST"])
def start():
    global _is_running, _generation
    body = request.get_json(silent=True) or {}
    speed = float(body.get("speed", 1.0))

    with _state_lock:
        if _is_running:
            return jsonify({"ok": False, "error": "already running"}), 409
        _generation += 1
        this_generation = _generation
        _is_running = True
        # drain any stale events
        while not _event_queue.empty():
            try:
                _event_queue.get_nowait()
            except queue.Empty:
                break

    t = threading.Thread(target=_replay, args=(app.config["PCAP_PATH"], speed, this_generation), daemon=True)
    t.start()
    return jsonify({"ok": True})


@app.route("/api/reset", methods=["POST"])
def reset():
    global _is_running, _generation
    with _state_lock:
        _generation += 1
        _is_running = False
        while not _event_queue.empty():
            try:
                _event_queue.get_nowait()
            except queue.Empty:
                break
    return jsonify({"ok": True})


@app.route("/api/stream")
def stream():
    def gen():
        yield "retry: 2000\n\n"
        while True:
            try:
                event = _event_queue.get(timeout=15)
                yield f"data: {json.dumps(event)}\n\n"
            except queue.Empty:
                yield ": keep-alive\n\n"

    return Response(gen(), mimetype="text/event-stream", headers={
        "Cache-Control": "no-cache",
        "X-Accel-Buffering": "no",
    })


def main():
    global _case_info
    parser = argparse.ArgumentParser()
    parser.add_argument("--pcap", default=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sample.pcap"))
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args()

    if not os.path.exists(args.pcap):
        print(f"PCAP not found: {args.pcap}", file=sys.stderr)
        sys.exit(1)

    app.config["PCAP_PATH"] = args.pcap
    print(f"[+] Hashing and indexing {args.pcap} ...")
    _case_info = _make_case_info(args.pcap)
    print(f"[+] Case: {_case_info}")
    print(f"[+] Open http://localhost:{args.port} in a browser")
    app.run(host="0.0.0.0", port=args.port, threaded=True)


if __name__ == "__main__":
    main()
