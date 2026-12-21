"""Certificate Transparency client (crt.sh).

Passive only: CT logs are a public append-only record. Querying them generates
zero traffic toward the domain owner's infrastructure.

Two API surfaces are used:
  1. /?q=<domain>&output=json  -> log entry metadata (id, names, validity, issuer)
  2. /?d=<crtsh_id>            -> the certificate itself, PEM

Surface (1) does NOT expose key algorithm or signature algorithm. Those
dimensions require fetching and parsing the certificate from surface (2).
This is the single most common shortcut in "PQC readiness" write-ups: reporting
issuer/expiry from CT metadata and implying the key algorithm was measured.

Operational notes:
  - crt.sh is a free community service and returns 502/504 under load.
    Default rate is deliberately low; be a good citizen or run your own CT
    log-tailer.
  - Only leaf certificates matching the queried name are retained.
  - An answer that is not a JSON list is a failed request, never an empty
    result. Until 0.17.0 `search` returned [] for it, and a host whose query
    failed that way was counted as a host without a certificate (T20).
  - Issuance history comes from the metadata surface alone. The interval
    between issuances needs `not_before`, `not_after` and the serial, which the
    metadata carries, so reading history costs no certificate fetch.
  - A connection that drops while an answer is being read is retried like a
    timeout. Until 0.18.0 only errors raised while connecting were retried, and
    a history query, whose answer is the largest this client asks for, failed
    its host on the first broken read.
"""

from __future__ import annotations

import datetime as dt
import http.client
import logging
import random
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

log = logging.getLogger(__name__)

USER_AGENT = (
    "pqc-crypto-agility-assessment/0.1 "
    "(passive CT collection; contact via repository issues)"
)
RETRY_STATUS = {429, 500, 502, 503, 504}

# Fields kept per issuance in a host's history. Nothing here names the host:
# the record that holds the history is keyed by host already, and the
# aggregate reads the list only through the cadence counts, which name no
# issuance.
HISTORY_FIELDS = ("serial_number", "not_before", "not_after", "entry_timestamp",
                  "issuer_ca_id")


class CrtShResponseError(RuntimeError):
    """crt.sh answered, and the answer is not a list of log entries.

    Under load crt.sh sometimes answers with an HTML error page, or with
    nothing, and a status of 200. Reading either as "no certificates" turns a
    failed request into a finding about the host.
    """


@dataclass
class RateLimiter:
    """Minimum-interval limiter with jitter. Deliberately simple: single process.

    `_last` starts as None rather than 0.0. With 0.0 the first call computes its
    elapsed time against the epoch of time.monotonic(), which on Linux is system
    uptime: large in practice, so the spurious initial sleep never shows up in
    normal runs and only appears when monotonic() happens to start small. That is
    the kind of defect that survives forever because the environment hides it.
    """

    min_interval: float = 2.0
    jitter: float = 0.4
    _last: float | None = None

    def wait(self) -> None:
        if self._last is None:
            self._last = time.monotonic()
            return
        sleep_for = self.min_interval - (time.monotonic() - self._last)
        if sleep_for > 0:
            time.sleep(sleep_for + random.uniform(0, self.jitter))
        self._last = time.monotonic()


class CrtShClient:
    BASE = "https://crt.sh/"

    def __init__(
        self,
        rate: RateLimiter | None = None,
        timeout: int = 45,
        max_retries: int = 4,
    ) -> None:
        self.rate = rate or RateLimiter()
        self.timeout = timeout
        self.max_retries = max_retries

    def _get(self, url: str) -> bytes:
        last_exc: Exception | None = None
        for attempt in range(self.max_retries):
            self.rate.wait()
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    return resp.read()
            except urllib.error.HTTPError as exc:
                last_exc = exc
                if exc.code not in RETRY_STATUS:
                    raise
            except (OSError, http.client.HTTPException) as exc:
                # OSError covers URLError, TimeoutError, a reset or refused
                # connection and an SSL error; HTTPException covers a body cut
                # short (IncompleteRead) and a server that hung up.
                last_exc = exc
            backoff = (2**attempt) + random.uniform(0, 1)
            log.warning("crt.sh retry %d/%d in %.1fs (%s)",
                        attempt + 1, self.max_retries, backoff, last_exc)
            time.sleep(backoff)
        raise RuntimeError(f"crt.sh unreachable after {self.max_retries} attempts: {last_exc}")

    def search(self, domain: str, exclude_expired: bool = True) -> list[dict]:
        """Return CT log entry metadata for a domain (identity match, not wildcard sweep).

        An empty list means crt.sh answered and holds no entry for the name. An
        answer that is empty, is not JSON, or is JSON but not a list raises
        CrtShResponseError, because none of them says anything about the host.
        """
        import json

        params = {"q": domain, "output": "json"}
        if exclude_expired:
            params["exclude"] = "expired"
        url = self.BASE + "?" + urllib.parse.urlencode(params)
        raw = self._get(url)
        if not raw.strip():
            raise CrtShResponseError(f"crt.sh returned an empty body for {domain}")
        try:
            entries = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise CrtShResponseError(
                f"crt.sh returned {len(raw)} bytes that are not JSON for {domain}") from exc
        if not isinstance(entries, list):
            raise CrtShResponseError(
                f"crt.sh returned JSON that is not a list for {domain}")
        return entries

    def fetch_certificate(self, crtsh_id: int) -> bytes:
        """Fetch a single certificate as PEM by crt.sh internal id."""
        return self._get(f"{self.BASE}?d={crtsh_id}")


def select_current_leaves(entries: list[dict], limit: int = 3) -> list[dict]:
    """Pick the most recently logged entries, deduplicated by serial number.

    Rationale: a host typically has several overlapping valid certs (renewals,
    multiple CDN edges). Parsing every historical entry burns the upstream API
    for no additional signal on *current* posture.
    """
    seen: set[str] = set()
    out: list[dict] = []
    for e in sorted(entries, key=lambda x: x.get("entry_timestamp") or "", reverse=True):
        serial = str(e.get("serial_number") or e.get("id"))
        if serial in seen:
            continue
        seen.add(serial)
        out.append(e)
        if len(out) >= limit:
            break
    return out


def _when(value) -> dt.datetime | None:
    """A crt.sh timestamp as an aware UTC datetime, or None when unreadable.

    crt.sh writes ISO 8601 without a zone; the log runs on UTC.
    """
    if not value:
        return None
    try:
        parsed = dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.UTC)


def current_entries(entries: list[dict], now: dt.datetime | None = None) -> list[dict]:
    """Keep the entries still valid at `now`.

    This is what `exclude=expired` does on the server, done locally, so one
    query can serve both the current posture and the history. An entry whose
    `not_after` cannot be read is kept: the certificate fetched for it carries
    its own validity, and dropping it would hide a current certificate.
    """
    now = now or dt.datetime.now(dt.UTC)
    kept = []
    for e in entries:
        until = _when(e.get("not_after"))
        if until is None or until > now:
            kept.append(e)
    return kept


def _logged(row: dict) -> str:
    """Sort key for a log entry's time; an entry without one sorts last."""
    return str(row.get("entry_timestamp") or "9999")


def issuance_history(entries: list[dict], limit: int = 500) -> tuple[list[dict], bool]:
    """One row per issuance, oldest first, and whether the list was cut.

    A certificate appears in the log twice, as a precertificate and as the
    certificate, under one serial number; the row is kept once, with the
    earliest log entry. When more than `limit` issuances remain, the most
    recent ones are kept, because the cadence metric reads the recent window.
    """
    by_serial: dict[str, dict] = {}
    for e in entries:
        serial = str(e.get("serial_number") or e.get("id") or "")
        if not serial:
            continue
        row = {k: e.get(k) for k in HISTORY_FIELDS}
        row["serial_number"] = serial
        known = by_serial.get(serial)
        if known is None or _logged(row) < _logged(known):
            by_serial[serial] = row
    rows = sorted(by_serial.values(),
                  key=lambda r: (str(r.get("not_before") or ""), r["serial_number"]))
    truncated = len(rows) > limit
    if truncated:
        rows = rows[-limit:]
    return rows, truncated
