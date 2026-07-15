"""
Data models for the packet ingestion pipeline.

These are the normalized, protocol-agnostic records that every downstream
module (DPI, signature detection, anomaly detection, timeline, evidence
export) will consume. Keeping this layer stable means later modules don't
need to know anything about Scapy internals.
"""

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Optional
import json


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


@dataclass
class PacketRecord:
    packet_id: int
    timestamp: float                # epoch seconds (float, sub-second precision)
    src_ip: Optional[str]
    dst_ip: Optional[str]
    src_port: Optional[int]
    dst_port: Optional[int]
    transport_protocol: str          # TCP / UDP / ICMP / OTHER
    app_protocol_guess: str          # DNS / HTTP / SMTP / HTTPS / UNKNOWN (port heuristic only — real DPI module refines this)
    length: int                      # total packet length on the wire
    ttl: Optional[int]
    tcp_flags: Optional[str]         # e.g. "SYN,ACK"
    payload_len: int
    payload_sha256: Optional[str]    # hash of the payload bytes (evidentiary integrity + dedup)
    malformed: bool = False
    parse_warning: Optional[str] = None

    @property
    def timestamp_iso(self) -> str:
        return _iso(self.timestamp)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["timestamp_iso"] = self.timestamp_iso
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict())


@dataclass
class FlowRecord:
    """A bidirectional session between two endpoints, identified by a
    normalized 5-tuple. This is what the 'Session Reconstruct' and
    'Timeline Correlate' modules will build on top of."""

    flow_id: str
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
    transport_protocol: str
    app_protocol_guess: str

    start_time: float
    end_time: float
    packet_count: int = 0
    byte_count: int = 0

    fwd_packets: int = 0             # src -> dst
    fwd_bytes: int = 0
    rev_packets: int = 0             # dst -> src
    rev_bytes: int = 0

    tcp_flags_seen: set = field(default_factory=set)
    state: str = "ongoing"           # ongoing / closed / reset

    @property
    def duration(self) -> float:
        return max(0.0, self.end_time - self.start_time)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["tcp_flags_seen"] = sorted(self.tcp_flags_seen)
        d["duration"] = self.duration
        d["start_time_iso"] = _iso(self.start_time)
        d["end_time_iso"] = _iso(self.end_time)
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict())
