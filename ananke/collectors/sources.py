"""Certificate sources, and the regime each one implies.

Until sprint 9 the collector was welded to Certificate Transparency. That was
honest while the only estate in scope belonged to third parties, but it made a
first-party engagement impossible: an operator who hands over a directory of
their own certificates had nowhere to put it.

A source is not only a way of getting bytes. It carries the regime the rest of
the pipeline has to respect, and the three attributes below are load-bearing:

`provenance`
    `measured` for Certificate Transparency: the log is an independent public
    record and nobody in the transaction chose what it contains. `reported` for
    an operator-supplied dump: each individual certificate is still parsed by us
    and its fields are measured, but the *completeness* of the set is a claim by
    the party paying for the report. Those are different epistemic objects and
    the output says which one produced it.

`modality`
    Carried into the aggregate and checked at aggregation time. Records from
    different modalities are never mixed into one set of counts, because
    "40% RSA" means something different across a public sample than across one
    operator's declared estate.

`first_party`
    Whether the estate belongs to the party the report is for. This is the only
    thing that may relax minimum bucket size, and only a source may assert it -
    never a command-line flag on its own. See `passive_cert.aggregate`.
"""

from __future__ import annotations

import datetime as dt
import logging
import re
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

try:
    from ananke.collectors.certparse import parse_certificate
    from ananke.collectors.crtsh import (
        CrtShClient,
        current_entries,
        issuance_history,
        select_current_leaves,
    )
    from ananke.collectors.store import COLLECTED, NOT_COLLECTED
    from ananke.config import load_milestone
except ImportError:  # pragma: no cover
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from ananke.collectors.certparse import parse_certificate
    from ananke.collectors.crtsh import (
        CrtShClient,
        current_entries,
        issuance_history,
        select_current_leaves,
    )
    from ananke.collectors.store import COLLECTED, NOT_COLLECTED
    from ananke.config import load_milestone

log = logging.getLogger("sources")

# Extensions read by the offline source. DER and PEM are both handled by
# `parse_certificate`, which sniffs the encoding and never raises.
PEM_SUFFIXES = {".pem", ".crt", ".cer", ".der"}

# A sector label names a category, never an organisation, and it travels into
# committed aggregates as a dictionary key - a position the disclosure guard's
# value scan does not walk. Two findings from the sprint 10 review close here:
# a label carrying a host identifier ("acme-bank.pl production") published the
# one thing the project promises never to publish, and a label carrying markup
# was stored XSS waiting for the HTML renderer. The fix is shape, not
# blocklist: lowercase letters, digits, hyphen and underscore, bounded length.
# Anything else is refused with the reason.
_SECTOR_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")


class SectorLabelError(ValueError):
    """Raised when a sector label is not a plain categorical token."""


def validate_sector(label: str) -> str:
    """Return the label if it is a safe categorical token, else raise.

    The dot is excluded deliberately: it is what makes a label host-shaped,
    and a sector never legitimately contains one.
    """
    candidate = (label or "").strip().lower()
    if not _SECTOR_RE.match(candidate):
        raise SectorLabelError(
            f"sector label {label!r} is not a plain token. Use lowercase "
            "letters, digits, '-' or '_', max 40 chars, no dots: a sector "
            "names a category (finance, logistics), never an organisation "
            "or a host."
        )
    return candidate


def _now() -> str:
    return dt.datetime.now(dt.UTC).isoformat()


@runtime_checkable
class CertificateSource(Protocol):
    """What the collector needs from any source of certificates."""

    name: str
    provenance: str
    modality: str
    first_party: bool

    def iter_records(self) -> Iterator[dict]:
        """Yield one host-level record per host, in store format."""
        ...


class CrtShSource:
    """Third-party estate through Certificate Transparency. Modality A.

    Sends no packet to any target host. The only network peer is crt.sh.

    With `history` on (the default from 0.17.0), one query per host returns
    expired entries as well. The current certificates are picked from it
    locally and fetched as before, and every issuance is kept in the record as
    metadata, for the cadence metric in `docs/ROTATION-CADENCE.md`. With
    `history` off, the query excludes expired entries on the server, as before
    0.17.0, and the record carries no history.

    With `www_fallback` on (the default from 0.20.0), a name with no current
    certificate that does not begin with `www.` is asked for again as
    `www.<name>`. A target list names an organisation by its domain, and many serve their site
    on the www name alone, so the bare name's last certificate can be years
    old. When the www name has current certificates, the record describes them
    and their history, and `identity` says which name it read. Every name asked
    is in `names_queried`.
    """

    name = "crt.sh"
    provenance = "measured"
    modality = "passive"
    first_party = False

    def __init__(
        self,
        targets: dict[str, list[str]],
        client: CrtShClient,
        leaves: int = 2,
        skip: Callable[[str], bool] | None = None,
        milestone=None,
        history: bool = True,
        history_limit: int = 500,
        www_fallback: bool = True,
    ) -> None:
        self.targets = targets
        self.client = client
        self.leaves = leaves
        # Callable taking a host and returning True when a fresh record exists.
        self.skip = skip
        self.milestone = milestone or load_milestone()
        self.history = history
        self.history_limit = history_limit
        self.www_fallback = www_fallback

    def iter_records(self) -> Iterator[dict]:
        total = sum(len(v) for v in self.targets.values())
        done = 0
        for sector, hosts in self.targets.items():
            for host in hosts:
                done += 1
                if self.skip is not None and self.skip(host):
                    log.info("[%d/%d] %s: fresh, skipping", done, total, host)
                    continue
                log.info("[%d/%d] %s (%s)", done, total, host, sector)
                yield self._collect_host(host, sector)

    def _collect_host(self, host: str, sector: str) -> dict:
        record: dict[str, Any] = {
            "host": host,
            "sector": sector,
            "collected_at": _now(),
            "source": self.name,
            "provenance": self.provenance,
            "modality": self.modality,
            "collection_status": NOT_COLLECTED,
            "identity": host,
            "names_queried": [host],
            "certificates": [],
            "errors": [],
        }
        try:
            entries = self.client.search(host, exclude_expired=not self.history)
        except Exception as exc:
            record["errors"].append(f"search: {exc}")
            return record
        current = current_entries(entries) if self.history else entries

        if not current and self.www_fallback and not host.startswith("www."):
            alias = f"www.{host}"
            record["names_queried"].append(alias)
            try:
                alias_entries = self.client.search(alias, exclude_expired=not self.history)
            except Exception as exc:
                # The run cannot tell whether the site has a certificate, so the
                # host is not collected and the next pass asks again.
                record["errors"].append(f"search: www: {exc}")
                return record
            alias_current = current_entries(alias_entries) if self.history else alias_entries
            if alias_current:
                record["identity"] = alias
                entries, current = alias_entries, alias_current

        if self.history:
            rows, truncated = issuance_history(entries, limit=self.history_limit)
            record["issuance_history"] = rows
            record["issuance_history_truncated"] = truncated

        if not current:
            # crt.sh answered and holds no current certificate for the name.
            record["collection_status"] = COLLECTED
            return record

        for entry in select_current_leaves(current, limit=self.leaves):
            cid = entry.get("id")
            if cid is None:
                record["errors"].append("entry without a crt.sh id")
                continue
            try:
                pem = self.client.fetch_certificate(int(cid))
            except Exception as exc:
                record["errors"].append(f"fetch {cid}: {exc}")
                continue
            d = parse_certificate(pem, milestone=self.milestone).to_dict()
            d["crtsh_id"] = cid
            d["ct_entry_timestamp"] = entry.get("entry_timestamp")
            record["certificates"].append(d)
        # The log names current certificates for the host. If none of them
        # could be fetched and read, the run learned nothing about the host.
        if any(not c.get("parse_error") for c in record["certificates"]):
            record["collection_status"] = COLLECTED
        return record


class LocalPemSource:
    """An operator's own certificates, read from a directory. Offline.

    No network peer at all: the pipeline never learns that these hosts exist
    from anywhere except the files handed to it.

    Host identity is taken from the certificate subject, not from the filename.
    A filename is a label someone typed; the subject is part of the signed
    object. Where a certificate carries no usable subject the record is keyed by
    file stem and says so, rather than silently inventing a host.

    Sector assignment is supplied by the caller, because a single operator's
    estate is one sector by construction and there is nothing in a certificate
    that reveals which.
    """

    name = "local-pem"
    provenance = "reported"
    modality = "first_party_offline"
    first_party = True

    def __init__(self, directory: Path, sector: str, milestone=None) -> None:
        self.directory = Path(directory)
        self.sector = validate_sector(sector)
        self.milestone = milestone or load_milestone()

    def iter_records(self) -> Iterator[dict]:
        files = sorted(
            p for p in self.directory.rglob("*")
            if p.is_file() and p.suffix.lower() in PEM_SUFFIXES
        )
        if not files:
            log.warning("no certificate files under %s", self.directory)
        by_host: dict[str, dict] = {}
        for path in files:
            try:
                raw = path.read_bytes()
            except OSError as exc:
                log.warning("unreadable: %s (%s)", path.name, exc)
                continue
            parsed = parse_certificate(raw, milestone=self.milestone)
            d = parsed.to_dict()
            host = self._host_for(d, path)
            record: dict[str, Any] = by_host.setdefault(host, {
                "host": host,
                "sector": self.sector,
                "collected_at": _now(),
                "source": self.name,
                "provenance": self.provenance,
                "modality": self.modality,
                "certificates": [],
                "errors": [],
            })
            # The filename is recorded for traceability back to the client's
            # dump, and is never used as evidence about the certificate.
            d["source_file"] = path.name
            record["certificates"].append(d)
        for host in sorted(by_host):
            record = by_host[host]
            # A file that held no readable certificate tells nothing about
            # whether its host has one: not collected, with the reason.
            readable = any(not c.get("parse_error") for c in record["certificates"])
            record["collection_status"] = COLLECTED if readable else NOT_COLLECTED
            if not readable:
                record["errors"].append("no readable certificate in the supplied files")
            yield record

    @staticmethod
    def _host_for(cert: dict, path: Path) -> str:
        cn = cert.get("subject_cn")
        if isinstance(cn, str) and cn.strip():
            return cn.strip().lstrip("*.").lower()
        for value in cert.get("san_dns") or []:
            if isinstance(value, str) and value.strip():
                return value.strip().lstrip("*.").lower()
        return f"unidentified-{path.stem.lower()}"
