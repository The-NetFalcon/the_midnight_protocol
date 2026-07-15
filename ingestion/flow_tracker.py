"""
Groups PacketRecords into bidirectional flows (sessions).

This is the foundation for "Session Reconstruct" and "Timeline Correlate"
in your forensic workflow, and it's also what feeds the anomaly detector —
Isolation Forest works on flow-level features (duration, byte counts,
packet counts), not individual packets.
"""

from typing import Dict, List, Optional
from .models import PacketRecord, FlowRecord


def _flow_key(p: PacketRecord):
    """Normalize direction so A->B and B->A packets land in the same flow.
    Falls back gracefully when ports are absent (e.g. ICMP)."""
    a = (p.src_ip, p.src_port)
    b = (p.dst_ip, p.dst_port)
    if a <= b:
        return (a, b, p.transport_protocol)
    return (b, a, p.transport_protocol)


class FlowTracker:
    def __init__(self):
        self._flows: Dict[tuple, FlowRecord] = {}
        self._next_flow_id = 1

    def update(self, p: PacketRecord) -> FlowRecord:
        key = _flow_key(p)
        flow = self._flows.get(key)

        if flow is None:
            flow = FlowRecord(
                flow_id=f"flow-{self._next_flow_id}",
                src_ip=p.src_ip or "unknown",
                dst_ip=p.dst_ip or "unknown",
                src_port=p.src_port,
                dst_port=p.dst_port,
                transport_protocol=p.transport_protocol,
                app_protocol_guess=p.app_protocol_guess,
                start_time=p.timestamp,
                end_time=p.timestamp,
            )
            self._next_flow_id += 1
            self._flows[key] = flow

        is_forward = (p.src_ip, p.src_port) == (flow.src_ip, flow.src_port)

        flow.packet_count += 1
        flow.byte_count += p.length
        flow.end_time = max(flow.end_time, p.timestamp)
        flow.start_time = min(flow.start_time, p.timestamp)

        if is_forward:
            flow.fwd_packets += 1
            flow.fwd_bytes += p.length
        else:
            flow.rev_packets += 1
            flow.rev_bytes += p.length

        if p.tcp_flags:
            for flag in p.tcp_flags.split(","):
                flow.tcp_flags_seen.add(flag)
            if "FIN" in p.tcp_flags or "RST" in p.tcp_flags:
                flow.state = "closed" if "FIN" in p.tcp_flags else "reset"

        return flow

    def get_flows(self) -> List[FlowRecord]:
        return list(self._flows.values())

    def get_flow(self, flow_id: str) -> Optional[FlowRecord]:
        for flow in self._flows.values():
            if flow.flow_id == flow_id:
                return flow
        return None
