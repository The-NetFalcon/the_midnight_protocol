"""
Live interface capture for the real-time dashboard.

Requires elevated privileges (root on Linux, or CAP_NET_RAW / Npcap admin
on other platforms) on whatever host actually runs this — that's an OS
permission, not something this code can work around, so failures here are
reported with a clear message rather than a raw traceback.
"""

from typing import Callable, Optional
from scapy.all import sniff

from .models import PacketRecord
from .packet_parser import parse_packet


class LiveCapture:
    def __init__(
        self,
        interface: Optional[str] = None,
        bpf_filter: Optional[str] = None,
        on_packet: Optional[Callable[[PacketRecord], None]] = None,
    ):
        """
        interface: e.g. "eth0". None lets Scapy pick the default.
        bpf_filter: standard BPF syntax, e.g. "tcp or udp port 53"
        on_packet: callback invoked with each normalized PacketRecord —
                   wire this to your WebSocket/Kafka producer for the
                   live dashboard feed.
        """
        self.interface = interface
        self.bpf_filter = bpf_filter
        self.on_packet = on_packet
        self._packet_id = 0

    def _handle_raw(self, raw_pkt):
        record = parse_packet(raw_pkt, self._packet_id)
        self._packet_id += 1
        if self.on_packet:
            self.on_packet(record)

    def start(self, count: int = 0, timeout: Optional[float] = None):
        """count=0 means capture indefinitely until timeout or interrupt."""
        try:
            sniff(
                iface=self.interface,
                filter=self.bpf_filter,
                prn=self._handle_raw,
                store=False,
                count=count,
                timeout=timeout,
            )
        except PermissionError as exc:
            raise PermissionError(
                "Live capture requires elevated privileges. On Linux, run "
                "with sudo or grant CAP_NET_RAW/CAP_NET_ADMIN to the "
                "python interpreter (e.g. `sudo setcap cap_net_raw,cap_net_admin=eip $(which python3)`)."
            ) from exc
        except OSError as exc:
            raise OSError(
                f"Could not open interface '{self.interface}'. Check the "
                "interface name (see `ip link` on Linux) and that it exists "
                "on this host."
            ) from exc
