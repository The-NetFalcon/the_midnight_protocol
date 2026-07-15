"""
Signature-based detection engine.

Checks each packet (plus its DPI-decoded fields, when available) against
a ruleset of known-bad IPs, domains, User-Agent strings, and raw payload
patterns. This is intentionally simple string/suffix/substring matching —
the same approach Suricata/YARA rules use at their core — rather than
anything that needs training data, so it catches known threats
immediately without waiting on the anomaly detector to learn what's normal.
"""

from typing import List, Optional

from .models import Alert
from .rule_loader import load_rules


class SignatureEngine:
    def __init__(self, rules_path: Optional[str] = None):
        self.rules = load_rules(rules_path)

    def check(self, record, decoded=None, raw_pkt=None) -> List[Alert]:
        """record: ingestion.models.PacketRecord
        decoded: optional dpi.models.DecodedRecord for the same packet
        raw_pkt: optional raw Scapy packet, needed only for payload signatures
        """
        alerts: List[Alert] = []
        alerts += self._check_ip_blocklist(record)
        if decoded is not None:
            alerts += self._check_domain_blocklist(record, decoded)
            alerts += self._check_user_agent(record, decoded)
            alerts += self._check_dns_tunneling(record, decoded)
        if raw_pkt is not None:
            alerts += self._check_payload_signatures(record, raw_pkt)
        return alerts

    def _check_ip_blocklist(self, record) -> List[Alert]:
        alerts = []
        for entry in self.rules["ip_blocklist"]:
            if record.src_ip == entry["ip"] or record.dst_ip == entry["ip"]:
                alerts.append(Alert(
                    rule_id=entry["id"],
                    rule_name=entry["name"],
                    category="known-bad-ip",
                    severity=entry.get("severity", "medium"),
                    description=f"Traffic observed with blocklisted IP {entry['ip']}",
                    matched_value=entry["ip"],
                    timestamp=record.timestamp,
                    src_ip=record.src_ip,
                    dst_ip=record.dst_ip,
                    packet_id=record.packet_id,
                ))
        return alerts

    def _check_domain_blocklist(self, record, decoded) -> List[Alert]:
        alerts = []
        if not (decoded.dns and decoded.dns.query_name):
            return alerts
        qname = decoded.dns.query_name.lower()
        for entry in self.rules["domain_blocklist"]:
            if qname == entry["suffix"].lower() or qname.endswith("." + entry["suffix"].lower()):
                alerts.append(Alert(
                    rule_id=entry["id"],
                    rule_name=entry["name"],
                    category="known-bad-domain",
                    severity=entry.get("severity", "medium"),
                    description=f"DNS query for blocklisted domain suffix '{entry['suffix']}'",
                    matched_value=qname,
                    timestamp=record.timestamp,
                    src_ip=record.src_ip,
                    dst_ip=record.dst_ip,
                    packet_id=record.packet_id,
                ))
        return alerts

    def _check_user_agent(self, record, decoded) -> List[Alert]:
        alerts = []
        if not (decoded.http and decoded.http.user_agent):
            return alerts
        ua = decoded.http.user_agent
        for entry in self.rules["user_agent_blocklist"]:
            if entry["pattern"].lower() in ua.lower():
                alerts.append(Alert(
                    rule_id=entry["id"],
                    rule_name=entry["name"],
                    category="suspicious-user-agent",
                    severity=entry.get("severity", "low"),
                    description=f"HTTP request used flagged User-Agent pattern '{entry['pattern']}'",
                    matched_value=ua,
                    timestamp=record.timestamp,
                    src_ip=record.src_ip,
                    dst_ip=record.dst_ip,
                    packet_id=record.packet_id,
                ))
        return alerts

    def _check_dns_tunneling(self, record, decoded) -> List[Alert]:
        alerts = []
        if decoded.dns and decoded.dns.suspected_tunneling:
            severity = "high" if len(decoded.dns.tunneling_reasons) >= 3 else "medium"
            alerts.append(Alert(
                rule_id="SIG-DNS-TUNNEL",
                rule_name="Suspected DNS tunneling",
                category="dns-tunneling",
                severity=severity,
                description="; ".join(decoded.dns.tunneling_reasons),
                matched_value=decoded.dns.query_name or "",
                timestamp=record.timestamp,
                src_ip=record.src_ip,
                dst_ip=record.dst_ip,
                packet_id=record.packet_id,
            ))
        return alerts

    def _check_payload_signatures(self, record, raw_pkt) -> List[Alert]:
        alerts = []
        try:
            from scapy.packet import Raw
            if not raw_pkt.haslayer(Raw):
                return alerts
            payload = bytes(raw_pkt[Raw].load)
        except Exception:
            return alerts

        for entry in self.rules["payload_signatures"]:
            pattern = entry["pattern"].encode("utf-8", errors="ignore")
            if pattern and pattern in payload:
                alerts.append(Alert(
                    rule_id=entry["id"],
                    rule_name=entry["name"],
                    category=entry.get("category", "payload-signature"),
                    severity=entry.get("severity", "medium"),
                    description=f"Payload matched known signature '{entry['name']}'",
                    matched_value=entry["pattern"][:60],
                    timestamp=record.timestamp,
                    src_ip=record.src_ip,
                    dst_ip=record.dst_ip,
                    packet_id=record.packet_id,
                ))
        return alerts
