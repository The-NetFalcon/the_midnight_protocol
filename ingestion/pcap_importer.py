"""
Streaming PCAP / PCAPNG file import.

Uses Scapy's PcapReader (not rdpcap) so multi-GB capture files from real
investigations don't have to be loaded fully into memory before analysis
can begin.
"""

import sys
from typing import Iterator, Optional
from scapy.utils import PcapReader

from .models import PacketRecord
from .packet_parser import parse_packet
from .evidence import sha256_file


class PcapImporter:
    def __init__(self, path: str):
        self.path = path
        self._packet_count = 0
        self._first_ts: Optional[float] = None
        self._last_ts: Optional[float] = None

    def file_hash(self) -> str:
        """SHA-256 of the raw capture file — compute this BEFORE parsing,
        so the evidentiary hash reflects exactly what was ingested."""
        return sha256_file(self.path)

    def iter_packets(self) -> Iterator[PacketRecord]:
        """Yields one PacketRecord per packet in the file, in order.
        Malformed packets are yielded too (flagged), never silently dropped —
        a forensic tool that drops evidence is worse than one that flags it."""
        for record, _raw_pkt in self.iter_packets_with_raw():
            yield record

    def iter_packets_with_raw(self):
        """Same as iter_packets(), but also yields the underlying Scapy
        packet object alongside each PacketRecord. The base ingestion
        pipeline doesn't need this (keeps memory flat over huge captures),
        but DPI needs the actual payload bytes to decode HTTP/DNS/SMTP —
        this is its access point, without re-reading the file a second time."""
        packet_id = 0
        with PcapReader(self.path) as reader:
            while True:
                try:
                    raw_pkt = reader.read_packet()
                except EOFError:
                    break
                except Exception as exc:
                    print(
                        f"[!] PCAP corrupted after packet {packet_id}, "
                        f"stopping import: {exc}",
                        file=sys.stderr,
                    )
                    break

                record = parse_packet(raw_pkt, packet_id, timestamp=float(raw_pkt.time))
                packet_id += 1
                self._packet_count += 1
                if self._first_ts is None:
                    self._first_ts = record.timestamp
                self._last_ts = record.timestamp
                yield record, raw_pkt

    @property
    def packet_count(self) -> int:
        return self._packet_count

    @property
    def capture_window(self):
        return self._first_ts, self._last_ts
