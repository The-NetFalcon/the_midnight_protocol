"""
Normalizes a raw Scapy packet into a PacketRecord.

This is intentionally shallow — it identifies transport protocol, ports,
and a best-effort application-protocol guess by well-known port. Real
Deep Packet Inspection (decoding actual HTTP/DNS/SMTP payloads) is the
next module in the roadmap; this layer just makes sure every packet,
however malformed, comes out the other side as a clean, uniform record
instead of crashing the pipeline.
"""

from typing import Optional
from scapy.all import Packet
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.packet import Raw

from .evidence import sha256_bytes

# Well-known ports used only for a coarse first-pass guess.
# The DPI module should replace/confirm this via actual payload inspection.
_APP_PROTOCOL_PORTS = {
    53: "DNS",
    80: "HTTP",
    8080: "HTTP",
    443: "HTTPS",
    25: "SMTP",
    587: "SMTP",
    465: "SMTP",
}


def _guess_app_protocol(src_port: Optional[int], dst_port: Optional[int]) -> str:
    for port in (dst_port, src_port):
        if port in _APP_PROTOCOL_PORTS:
            return _APP_PROTOCOL_PORTS[port]
    return "UNKNOWN"


def _tcp_flags_str(tcp_layer) -> str:
    # scapy exposes flags both as an int and via .sprintf; sprintf is the
    # readable one (e.g. "SA" -> we expand to "SYN,ACK")
    flag_map = {
        "F": "FIN", "S": "SYN", "R": "RST", "P": "PSH",
        "A": "ACK", "U": "URG", "E": "ECE", "C": "CWR",
    }
    raw = tcp_layer.sprintf("%TCP.flags%")
    return ",".join(flag_map.get(ch, ch) for ch in raw)


def parse_packet(pkt: Packet, packet_id: int, timestamp: Optional[float] = None) -> "PacketRecord":
    from .models import PacketRecord  # local import avoids a circular import

    ts = float(timestamp if timestamp is not None else getattr(pkt, "time", 0.0))
    length = len(pkt)

    src_ip = dst_ip = None
    ttl = None
    transport_protocol = "OTHER"
    src_port = dst_port = None
    tcp_flags = None
    malformed = False
    warning = None

    try:
        if pkt.haslayer(IP):
            ip_layer = pkt[IP]
            src_ip, dst_ip, ttl = ip_layer.src, ip_layer.dst, ip_layer.ttl
        elif pkt.haslayer(IPv6):
            ip_layer = pkt[IPv6]
            src_ip, dst_ip, ttl = ip_layer.src, ip_layer.dst, ip_layer.hlim

        if pkt.haslayer(TCP):
            transport_protocol = "TCP"
            tcp_layer = pkt[TCP]
            src_port, dst_port = int(tcp_layer.sport), int(tcp_layer.dport)
            tcp_flags = _tcp_flags_str(tcp_layer)
        elif pkt.haslayer(UDP):
            transport_protocol = "UDP"
            udp_layer = pkt[UDP]
            src_port, dst_port = int(udp_layer.sport), int(udp_layer.dport)
        elif pkt.haslayer(ICMP):
            transport_protocol = "ICMP"
    except Exception as exc:  # a truncated/malformed packet should never kill the pipeline
        malformed = True
        warning = f"partial parse: {exc}"

    payload_bytes = b""
    if pkt.haslayer(Raw):
        try:
            payload_bytes = bytes(pkt[Raw].load)
        except Exception as exc:
            malformed = True
            warning = (warning + "; " if warning else "") + f"payload extraction failed: {exc}"

    return PacketRecord(
        packet_id=packet_id,
        timestamp=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        transport_protocol=transport_protocol,
        app_protocol_guess=_guess_app_protocol(src_port, dst_port),
        length=length,
        ttl=ttl,
        tcp_flags=tcp_flags,
        payload_len=len(payload_bytes),
        payload_sha256=sha256_bytes(payload_bytes) if payload_bytes else None,
        malformed=malformed,
        parse_warning=warning,
    )
