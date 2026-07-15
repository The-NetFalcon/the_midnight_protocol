"""
Dispatches each raw packet to the right protocol decoder based on the
ingestion layer's coarse app_protocol_guess, then confirms/refines it
with actual payload inspection.
"""

from typing import Optional

from .models import DecodedRecord
from .dns_decoder import decode_dns
from .http_decoder import decode_http
from .smtp_decoder import decode_smtp


class DPIEngine:
    def process(self, raw_pkt, packet_id: int, app_protocol_guess: str = "UNKNOWN") -> Optional[DecodedRecord]:
        """raw_pkt: the Scapy packet object (from PcapImporter.iter_packets_with_raw()
        or LiveCapture). Returns None if no supported application protocol
        was identified in this packet — that's normal for most packets."""

        dns = decode_dns(raw_pkt)
        if dns is not None:
            return DecodedRecord(packet_id=packet_id, app_protocol="DNS", dns=dns)

        http = decode_http(raw_pkt)
        if http is not None:
            return DecodedRecord(packet_id=packet_id, app_protocol="HTTP", http=http)

        smtp = decode_smtp(raw_pkt)
        if smtp is not None:
            return DecodedRecord(packet_id=packet_id, app_protocol="SMTP", smtp=smtp)

        return None
