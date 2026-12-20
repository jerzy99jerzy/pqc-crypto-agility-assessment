"""Idempotent per-host store with atomic writes.

Design constraints:
  - one file per host, keyed by host, so a rerun is resumable at host granularity
  - write via tmp file + os.replace (atomic on POSIX within the same filesystem)
  - TTL-based freshness so reruns do not re-hit upstream APIs; a host the last
    run did not collect is never fresh, so the next run asks for it again
  - raw store lives under data/raw/ which is git-ignored; only sector-level
    aggregates are ever committed
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import time
from pathlib import Path
from typing import Any

_SAFE = re.compile(r"[^a-z0-9._-]+")

COLLECTED = "collected"
NOT_COLLECTED = "not_collected"


def collection_status(record: dict[str, Any]) -> str:
    """Whether a host record holds what the source could read about the host.

    `collected`: the source answered. A host with no certificate under that
    answer is a host without a certificate, which is a finding about the host.
    `not_collected`: the source did not answer, or it named certificates and
    none of them could be read, which is a finding about the run.

    Sources write the status from 0.17.0. A record written earlier carries
    none, and is read as not collected when it holds errors and no parsed
    certificate, because that is what such a record meant.
    """
    status = record.get("collection_status")
    if status in (COLLECTED, NOT_COLLECTED):
        return str(status)
    parsed = [c for c in record.get("certificates") or [] if not c.get("parse_error")]
    if record.get("errors") and not parsed:
        return NOT_COLLECTED
    return COLLECTED


# Filesystem limits are typically 255 bytes per name. A subject CN is capped at
# 64 by X.509, but a SAN dNSName is not, and the offline source derives host
# identity from SAN when the subject is empty - so the key length is
# attacker-chosen. Cap it and keep uniqueness with a digest suffix; a hostile
# estate must not be able to stop a run with one long name (found in the
# sprint 10 review, probe P5).
_MAX_KEY = 120


def host_key(host: str) -> str:
    key = _SAFE.sub("_", host.strip().lower()).strip("_") or "unnamed"
    if len(key) > _MAX_KEY:
        digest = hashlib.sha256(key.encode()).hexdigest()[:12]
        key = f"{key[:_MAX_KEY]}-{digest}"
    return key


class HostStore:
    def __init__(self, root: Path, ttl_seconds: int = 7 * 24 * 3600) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.ttl = ttl_seconds

    def path_for(self, host: str) -> Path:
        return self.root / f"{host_key(host)}.json"

    def is_fresh(self, host: str) -> bool:
        """True when a collected record for the host is younger than the TTL.

        A record the last run failed to collect is never fresh. Until 0.17.0
        freshness read the file's age alone, so a host whose query had failed
        was skipped by every rerun inside the TTL and stayed counted as a host
        without a certificate (T20).
        """
        p = self.path_for(host)
        if not p.exists():
            return False
        if (time.time() - p.stat().st_mtime) >= self.ttl:
            return False
        record = self.read(host)
        return record is not None and collection_status(record) == COLLECTED

    def read(self, host: str) -> dict[str, Any] | None:
        p = self.path_for(host)
        if not p.exists():
            return None
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return None  # treat a torn/corrupt file as absent; it will be rewritten

    def write(self, host: str, payload: dict[str, Any]) -> Path:
        p = self.path_for(host)
        fd, tmp = tempfile.mkstemp(dir=str(self.root), suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, ensure_ascii=False, indent=2, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, p)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
        return p

    def iter_records(self):
        for p in sorted(self.root.glob("*.json")):
            try:
                yield json.loads(p.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                continue


def write_json_atomic(path: Path, payload: Any) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return path
