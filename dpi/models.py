"""
Decoded application-layer records.

These sit alongside (not instead of) the ingestion layer's PacketRecord —
DPI adds protocol-specific structure on top of what ingestion already
normalized. Signature detection and the tunneling detector consume these
directly.
"""

from dataclasses import dataclass, field, asdict
from typing import Optional, List, Dict
import json


@dataclass
class DNSDecoded:
    is_response: bool
    query_name: Optional[str]
    query_type: Optional[str]
    response_code: Optional[str]
    answers: List[str]

    qname_length: int
    qname_label_count: int
    qname_max_label_length: int
    qname_entropy: float
    suspected_tunneling: bool
    tunneling_reasons: List[str] = field(default_factory=list)


@dataclass
class HTTPDecoded:
    is_request: bool
    method: Optional[str]
    path: Optional[str]
    version: Optional[str]
    status_code: Optional[int]
    host: Optional[str]
    user_agent: Optional[str]
    content_length: Optional[int]
    headers: Dict[str, str] = field(default_factory=dict)


@dataclass
class SMTPDecoded:
    is_response: bool
    command: Optional[str]        # HELO / EHLO / MAIL FROM / RCPT TO / DATA / QUIT / ...
    argument: Optional[str]
    reply_code: Optional[int]
    raw_line: str


@dataclass
class DecodedRecord:
    packet_id: int
    app_protocol: str             # DNS / HTTP / SMTP / UNKNOWN
    dns: Optional[DNSDecoded] = None
    http: Optional[HTTPDecoded] = None
    smtp: Optional[SMTPDecoded] = None

    def to_dict(self) -> dict:
        return {
            "packet_id": self.packet_id,
            "app_protocol": self.app_protocol,
            "dns": asdict(self.dns) if self.dns else None,
            "http": asdict(self.http) if self.http else None,
            "smtp": asdict(self.smtp) if self.smtp else None,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict())
