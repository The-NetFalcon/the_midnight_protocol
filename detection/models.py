"""Alert model produced by both the signature engine and the beacon detector."""

from dataclasses import dataclass, field, asdict
from typing import Optional
import json
import uuid


@dataclass
class Alert:
    rule_id: str
    rule_name: str
    category: str            # malware-c2 / known-bad-domain / known-bad-ip / suspicious-user-agent /
                              # payload-signature / dns-tunneling / possible-beaconing
    severity: str             # low / medium / high / critical
    description: str
    matched_value: str
    timestamp: float
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    packet_id: Optional[int] = None
    flow_id: Optional[str] = None
    evidence: Optional[dict] = None   # optional extra structured data (e.g. beacon intervals) for UI/report use
    alert_id: str = field(default_factory=lambda: str(uuid.uuid4()))

    def to_dict(self) -> dict:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict())
