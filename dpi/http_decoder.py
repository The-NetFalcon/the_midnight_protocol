"""
Lightweight HTTP/1.x decoder.

Deliberately hand-rolled instead of depending on scapy's optional HTTP
layer (which isn't installed by default and needs cryptography extras) —
plaintext HTTP is simple enough to parse directly from the TCP payload.
This only decodes packets that *start* a request/response (i.e. contain
the request-line or status-line); a full TCP reassembly layer for
multi-packet bodies is future work, noted in the README.
"""

import re
from typing import Optional
from scapy.layers.inet import TCP
from scapy.packet import Raw

from .models import HTTPDecoded

_REQUEST_LINE = re.compile(rb"^([A-Z]{3,10}) (\S+) (HTTP/\d\.\d)\r?\n")
_STATUS_LINE = re.compile(rb"^(HTTP/\d\.\d) (\d{3}) ")


def decode_http(pkt) -> Optional[HTTPDecoded]:
    if not pkt.haslayer(TCP) or not pkt.haslayer(Raw):
        return None

    payload: bytes = bytes(pkt[Raw].load)

    req_match = _REQUEST_LINE.match(payload)
    status_match = _STATUS_LINE.match(payload)
    if not req_match and not status_match:
        return None

    # split headers (best-effort; body may be truncated/absent in this packet)
    header_block = payload.split(b"\r\n\r\n", 1)[0]
    lines = header_block.split(b"\r\n")[1:]  # skip request/status line
    headers = {}
    for line in lines:
        if b":" in line:
            k, _, v = line.partition(b":")
            try:
                headers[k.decode(errors="replace").strip()] = v.decode(errors="replace").strip()
            except Exception:
                continue

    if req_match:
        method = req_match.group(1).decode()
        path = req_match.group(2).decode(errors="replace")
        version = req_match.group(3).decode()
        content_length = int(headers["Content-Length"]) if "Content-Length" in headers else None
        return HTTPDecoded(
            is_request=True,
            method=method,
            path=path,
            version=version,
            status_code=None,
            host=headers.get("Host"),
            user_agent=headers.get("User-Agent"),
            content_length=content_length,
            headers=headers,
        )
    else:
        version = status_match.group(1).decode()
        status_code = int(status_match.group(2))
        content_length = int(headers["Content-Length"]) if "Content-Length" in headers else None
        return HTTPDecoded(
            is_request=False,
            method=None,
            path=None,
            version=version,
            status_code=status_code,
            host=headers.get("Host"),
            user_agent=headers.get("User-Agent"),
            content_length=content_length,
            headers=headers,
        )
