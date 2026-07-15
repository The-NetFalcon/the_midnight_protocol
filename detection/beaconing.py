"""
Beaconing classifier: groups packets by (src_ip, dst_ip) — ignoring port,
since beacon malware often varies source port per check-in — and flags
pairs whose inter-arrival times are suspiciously regular. Regular
periodicity is the signature of automated check-in behavior; humans and
normal applications don't generate traffic at near-constant intervals.

This is a simple statistical heuristic (coefficient of variation of
inter-arrival times), not a machine-learned model — it's meant to give
the "automated attack classification" differentiator without waiting on
the AI anomaly detection module, and it's easy to explain to a judge.
"""

import statistics
from collections import defaultdict
from typing import List

from .models import Alert


class BeaconDetector:
    def __init__(self, min_occurrences: int = 5, max_jitter_ratio: float = 0.15, min_interval_seconds: float = 1.0):
        """
        min_occurrences: need at least this many packets between a pair
            before periodicity is meaningful.
        max_jitter_ratio: coefficient of variation (stdev/mean) of
            inter-arrival times below this is considered "suspiciously
            regular". Real user traffic is typically well above 0.5;
            scripted beacons often sit under 0.1.
        min_interval_seconds: ignore pairs whose mean inter-arrival time is
            below this. Real C2 beacons check in every several seconds to
            minutes; sub-second regularity almost always means a single
            logical exchange (a TCP handshake, one DNS burst, one SMTP
            session) rather than repeated automated check-ins, and would
            otherwise false-positive constantly.
        """
        self.min_occurrences = min_occurrences
        self.max_jitter_ratio = max_jitter_ratio
        self.min_interval_seconds = min_interval_seconds

    def analyze(self, packet_records: List) -> List[Alert]:
        groups = defaultdict(list)
        for p in packet_records:
            if not p.src_ip or not p.dst_ip:
                continue
            key = tuple(sorted((p.src_ip, p.dst_ip)))
            groups[key].append(p.timestamp)

        alerts = []
        for (ip_a, ip_b), timestamps in groups.items():
            timestamps = sorted(timestamps)
            if len(timestamps) < self.min_occurrences:
                continue

            intervals = [b - a for a, b in zip(timestamps, timestamps[1:])]
            intervals = [i for i in intervals if i > 0]
            if len(intervals) < self.min_occurrences - 1:
                continue

            mean_interval = statistics.mean(intervals)
            if mean_interval < self.min_interval_seconds:
                continue
            stdev_interval = statistics.pstdev(intervals)
            jitter_ratio = stdev_interval / mean_interval

            if jitter_ratio <= self.max_jitter_ratio:
                alerts.append(Alert(
                    rule_id="BEACON-001",
                    rule_name="Regular-interval connection pattern",
                    category="possible-beaconing",
                    severity="high" if jitter_ratio < 0.05 else "medium",
                    description=(
                        f"{len(timestamps)} packets between {ip_a} and {ip_b} "
                        f"at ~{mean_interval:.2f}s intervals (jitter ratio "
                        f"{jitter_ratio:.3f}) — consistent with automated "
                        f"C2 check-in behavior rather than human/application traffic."
                    ),
                    matched_value=f"{ip_a}<->{ip_b}",
                    timestamp=timestamps[0],
                    src_ip=ip_a,
                    dst_ip=ip_b,
                    evidence={"intervals": [round(i, 3) for i in intervals], "mean_interval": round(mean_interval, 3), "jitter_ratio": round(jitter_ratio, 4)},
                ))
        return alerts
