"""Small shared helpers for DPI decoders."""

import math
from collections import Counter


def shannon_entropy(s: str) -> float:
    """Bits of entropy per character. Random/base32/base64-looking strings
    (as used to smuggle data through DNS labels) score noticeably higher
    than normal hostnames — e.g. 'www.example.com' scores ~3.0-3.5,
    while a base32 blob scores ~4.5-5.0 (max for a 32-symbol alphabet is 5.0)."""
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())
