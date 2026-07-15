"""
Lightweight SMTP decoder — parses commands (client->server) and reply
codes (server->client) from the plaintext SMTP conversation. Like the
HTTP decoder, this works per-packet on plaintext lines; it won't decode
STARTTLS'd sessions (nothing can, without the private key) but will
correctly flag that a session upgraded to TLS if you extend it to watch
for the STARTTLS command.
"""

import re
from typing import Optional
from scapy.layers.inet import TCP
from scapy.packet import Raw

from .models import SMTPDecoded

_COMMANDS = ("HELO", "EHLO", "MAIL FROM", "RCPT TO", "DATA", "QUIT", "RSET", "STARTTLS", "AUTH")
_REPLY_LINE = re.compile(rb"^(\d{3})[ -](.*)")


def decode_smtp(pkt) -> Optional[SMTPDecoded]:
    if not pkt.haslayer(TCP) or not pkt.haslayer(Raw):
        return None

    tcp = pkt[TCP]
    if tcp.sport != 25 and tcp.dport != 25 and tcp.sport != 587 and tcp.dport != 587:
        return None

    payload: bytes = bytes(pkt[Raw].load)
    first_line = payload.split(b"\r\n", 1)[0]

    # server -> client reply (3-digit code)
    reply_match = _REPLY_LINE.match(first_line)
    if reply_match:
        code = int(reply_match.group(1))
        text = reply_match.group(2).decode(errors="replace")
        return SMTPDecoded(
            is_response=True,
            command=None,
            argument=None,
            reply_code=code,
            raw_line=text,
        )

    # client -> server command
    try:
        text = first_line.decode(errors="replace").strip()
    except Exception:
        return None

    upper = text.upper()
    for cmd in _COMMANDS:
        if upper.startswith(cmd):
            argument = text[len(cmd):].strip(" :")
            return SMTPDecoded(
                is_response=False,
                command=cmd,
                argument=argument or None,
                reply_code=None,
                raw_line=text,
            )

    return None
