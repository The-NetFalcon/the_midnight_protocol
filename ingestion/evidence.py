"""
Chain-of-custody helpers used at ingestion time.

Hashing evidence the moment it enters the pipeline (rather than only at
export time) means you can prove a captured file or packet hasn't been
altered since the second it was captured — this is what your forensic
report needs to be legally defensible.
"""

import hashlib
import os
import time
from typing import Optional


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str, chunk_size: int = 1024 * 1024) -> str:
    """Stream a file through SHA-256 rather than loading it fully into
    memory — PCAPs from real investigations can be several GB."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def build_ingestion_manifest(
    source_path: Optional[str],
    packet_count: int,
    first_ts: Optional[float],
    last_ts: Optional[float],
    file_hash: Optional[str],
    case_id: Optional[str] = None,
    investigator: Optional[str] = None,
) -> dict:
    """A signable manifest describing one ingestion run. This is the
    unit that should get written to the immutable audit log and later
    referenced by the Case & Evidence module."""
    return {
        "source_path": source_path,
        "source_file_sha256": file_hash,
        "packet_count": packet_count,
        "capture_window_start": first_ts,
        "capture_window_end": last_ts,
        "ingested_at": time.time(),
        "case_id": case_id,
        "investigator": investigator,
    }
