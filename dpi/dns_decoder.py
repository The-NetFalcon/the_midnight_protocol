"""
DNS decoding + a first-pass tunneling heuristic.

The heuristic here is intentionally simple and explainable (long labels,
high entropy, unusual query volume per name) — good enough to flag
candidates for the dedicated tunneling-detection module to confirm with
time-series analysis across a full flow, not just one packet.
"""

from typing import Optional
from scapy.layers.dns import DNS

from .models import DNSDecoded
from .utils import shannon_entropy

# Thresholds are deliberately conservative starting points — tune against
# real traffic. A legitimate long hostname shouldn't trip more than one
# of these; tunneling payloads tend to trip several at once.
_QNAME_LENGTH_THRESHOLD = 50        # normal hostnames rarely exceed this
_LABEL_LENGTH_THRESHOLD = 30        # DNS labels max out at 63; tunneling tools push close to that
_ENTROPY_THRESHOLD = 3.8            # base32/64-encoded data scores high; English words score ~2.5-3.5


def decode_dns(pkt) -> Optional[DNSDecoded]:
    if not pkt.haslayer(DNS):
        return None

    dns = pkt[DNS]
    is_response = bool(dns.qr == 1)

    query_name = None
    query_type = None
    if dns.qd is not None and dns.qdcount and dns.qdcount > 0:
        try:
            qname_raw = dns.qd.qname
            query_name = qname_raw.decode(errors="replace").rstrip(".") if isinstance(qname_raw, bytes) else str(qname_raw).rstrip(".")
            query_type = dns.qd.sprintf("%qtype%")
        except Exception:
            pass

    response_code = dns.sprintf("%rcode%") if is_response else None

    answers = []
    if is_response and dns.ancount:
        an = dns.an
        for _ in range(dns.ancount):
            if an is None:
                break
            try:
                rdata = an.rdata
                if isinstance(rdata, bytes):
                    rdata = rdata.decode(errors="replace")
                answers.append(str(rdata))
            except Exception:
                pass
            an = an.payload if hasattr(an, "payload") else None
            if not isinstance(an, type(dns.an)):
                break

    qname_length = len(query_name) if query_name else 0
    labels = query_name.split(".") if query_name else []
    label_count = len(labels)
    max_label_length = max((len(l) for l in labels), default=0)
    # entropy of the longest label is the most informative signal — that's
    # usually where encoded exfil data lives, e.g. <blob>.tunnel.evil.com
    longest_label = max(labels, key=len) if labels else ""
    entropy = shannon_entropy(longest_label)

    reasons = []
    if qname_length > _QNAME_LENGTH_THRESHOLD:
        reasons.append(f"qname length {qname_length} > {_QNAME_LENGTH_THRESHOLD}")
    if max_label_length > _LABEL_LENGTH_THRESHOLD:
        reasons.append(f"label length {max_label_length} > {_LABEL_LENGTH_THRESHOLD}")
    if entropy > _ENTROPY_THRESHOLD:
        reasons.append(f"label entropy {entropy:.2f} > {_ENTROPY_THRESHOLD}")
    if query_type in ("TXT", "NULL", "CNAME") and (max_label_length > 20 or entropy > 3.5):
        reasons.append(f"unusual qtype {query_type} with high-entropy/long label")

    return DNSDecoded(
        is_response=is_response,
        query_name=query_name,
        query_type=query_type,
        response_code=response_code,
        answers=answers,
        qname_length=qname_length,
        qname_label_count=label_count,
        qname_max_label_length=max_label_length,
        qname_entropy=round(entropy, 3),
        suspected_tunneling=len(reasons) > 0,
        tunneling_reasons=reasons,
    )
