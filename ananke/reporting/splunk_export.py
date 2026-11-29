#!/usr/bin/env python3
"""Export the committed aggregates to Splunk, as HEC events or as a file.

What leaves the machine is what the repository already commits. This module
reads `data/aggregates/` and nothing else: never the raw store, never a target
list. Every event is passed through the structural disclosure guard on its own
before anything is written or sent, and one failing event stops the export
whole. A run that half-exports is worse than one that refuses, because the
missing half is invisible from the receiving side.

Three ways out, the same events in each:

    pqc-splunk --out exports/batch.json    a file, the exact HEC request body
    pqc-splunk --send-file exports/...     that file, after review, re-guarded
    pqc-splunk --send                      built and sent in one step

The file exists so that the party who owns the receiving Splunk can read, line
by line, what will enter it before it does. `--send-file` re-runs the guard on
every line, so a file edited after it was written is held to the same rule.

Transport rules, each one a refusal rather than a degraded mode:

- https only. Plain http is allowed to a loopback address alone, behind its own
  variable, for a development HEC container.
- TLS verification is always on. A private CA is trusted by pointing
  ANANKE_HEC_CA_BUNDLE at it; there is no switch that turns verification off,
  because one would be used once in an emergency and then never removed.
- The token travels in the Authorization header, never in the URL. A URL with a
  query string or credentials is refused, which also refuses HEC's query-string
  authorisation.
- Redirects are refused, not followed: a redirect re-sends the body and the
  header to wherever the receiver says.
- The response body is not read. The status code decides success, and nothing
  the receiver says re-enters the pipeline.
- No retry. A failed delivery is an exit code; the next run re-sends, and the
  receiving side de-duplicates on the fields every event carries (`artifact`,
  `artifact_generated_at`, and `sector` or `library` where they apply).

What this module does not do: authenticate the receiver beyond its certificate,
protect the token at rest (it comes from the environment or a 0600 file), or
stop an operator from pointing it at the wrong host. The URL is configuration,
not input.

`ananke-splunk/1` is the contract. A breaking change to an event's fields bumps
the suffix; the existing identifier is never repurposed.
"""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import logging
import os
import re
import ssl
import stat
import sys
import tempfile
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib import error as urlerror
from urllib import request as urlrequest
from urllib.parse import urlsplit, urlunsplit

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))
from ananke import __version__  # noqa: E402
from ananke.collectors.disclosure import (  # noqa: E402
    DisclosureViolation,
    assert_no_host_identifiers,
)

log = logging.getLogger("splunk_export")

AGG_DIR = REPO_ROOT / "data" / "aggregates"
EXPORT_DIR = REPO_ROOT / "exports"

# No dot in the identifier: `ananke.splunk` is host-shaped, and the guard this
# module runs on every event would refuse its own schema field.
SCHEMA = "ananke-splunk/1"
SOURCE_RUN = "pqc-splunk"

# One sourcetype per question, fixed: field extraction on the receiving side is
# configuration against a name, and a name that varies is configuration that
# breaks.
ST_RUN = "ananke:run"
ST_SELECTION = "ananke:selection"
ST_SECTOR = "ananke:sector"
ST_SCORE = "ananke:score"
ST_KEYS = "ananke:keys"
ST_CROSSCHECK = "ananke:crosscheck"
ST_CAPABILITY = "ananke:capability"
SOURCETYPES = frozenset({ST_RUN, ST_SELECTION, ST_SECTOR, ST_SCORE, ST_KEYS,
                         ST_CROSSCHECK, ST_CAPABILITY})

# Artefacts that are read but never exported, with the reason that goes into
# the run event. Anything else in the directory that no builder maps is skipped
# too, by name, so a new artefact is exported only after someone decides how.
NOT_EXPORTED = {
    "handshake_demo.json": "names the allowlisted hosts it probed, so the "
                           "structural guard does not admit it (T1)",
}

HEC_EVENT_PATHS = ("/services/collector", "/services/collector/event",
                   "/services/collector/event/1.0")
HEC_HEALTH_PATH = "/services/collector/health"

# Batches stay far below any receiver's request limit. The exports this tool
# produces are kilobytes, so the limit only matters for a large first-party
# capability inventory. [assumption: no receiver limit read; 512 KiB is well
# under the HEC defaults the documentation describes]
MAX_BATCH_BYTES = 512 * 1024
MAX_BATCH_EVENTS = 500
TIMEOUT_S = 30

# Splunk index names: lowercase letters, digits, underscore and hyphen, not
# starting with either of the last two. Checked here so a typo costs zero
# requests rather than a 400 from the receiver.
# Both shapes are applied with fullmatch: `$` in a pattern matches before a
# trailing newline, so `^...$` with match() accepts "value\n", which is exactly
# the stray character the token check exists to refuse.
_INDEX_SHAPE = re.compile(r"[a-z0-9][a-z0-9_-]{0,79}")
# A token goes into a header verbatim. CR or LF would end the header and start
# another one, and whitespace has no business in a credential either way.
_TOKEN_SHAPE = re.compile(r"[!-~]{1,512}")

# Status codes from the table HEC's troubleshooting page documents, mapped to
# what an operator checks first. 413 is not in that table; its meaning is
# HTTP's own (RFC 9110). The body that would say which of several meanings
# applies is not read, so a code with several gets all of them.
_STATUS_HINTS = {
    400: "the batch was refused: an index the token may not write to, a "
         "malformed event, or an invalid or disabled token",
    401: "no token, or the Authorization header was not accepted",
    403: "the token is invalid or disabled",
    413: "the request is larger than the receiver accepts",
    429: "the HEC queue is at capacity",
    500: "the receiver reported an internal error",
    503: "HEC is busy, unhealthy or shutting down",
}


class ConfigError(ValueError):
    """Configuration that cannot be honoured. Raised before any request."""


class DeliveryError(RuntimeError):
    """The receiver could not be reached or refused the batch."""


# --------------------------------------------------------------------------- #
# Events
# --------------------------------------------------------------------------- #
def _epoch(iso: str | None) -> float | None:
    if not iso:
        return None
    try:
        parsed = dt.datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.UTC)
    return round(parsed.timestamp(), 3)


def _tristate(counter: dict | None) -> tuple[int, int, int]:
    """(true, false, unknown) from a counter keyed by str(True/False/None).

    Every key that is not "True" or "False" counts as unknown, so a state the
    aggregate gains later lands in the unknown bucket rather than vanishing.
    """
    counter = counter or {}
    true = int(counter.get("True", 0))
    false = int(counter.get("False", 0))
    unknown = sum(int(v) for k, v in counter.items() if k not in ("True", "False"))
    return true, false, unknown


def _counts(value: Any) -> dict[str, int]:
    return {str(k): int(v) for k, v in (value or {}).items()}


def _base(export_id: str, artifact: str, doc: dict, provenance: str) -> dict:
    return {
        "schema": SCHEMA,
        "export_id": export_id,
        "ananke_version": __version__,
        "artifact": artifact,
        "artifact_generated_at": doc.get("generated_at"),
        "provenance": provenance,
    }


def _sector_events(doc: dict, export_id: str) -> list[dict]:
    policy = doc.get("disclosure_policy") or {}
    milestone = (doc.get("milestone") or {}).get("date")
    out = []
    for sector, agg in sorted((doc.get("sectors") or {}).items()):
        k_true, k_false, k_unknown = _tristate(agg.get("quantum_vulnerable_key"))
        b_true, b_false, b_unknown = _tristate(
            agg.get("valid_beyond_milestone", agg.get("valid_beyond_2030_milestone")))
        event = _base(export_id, "sectors.json", doc, str(doc.get("provenance", "measured")))
        event.update({
            "sector": sector,
            "modality": doc.get("modality"),
            "milestone": milestone,
            "hosts_observed": int(agg.get("hosts_observed", 0)),
            "hosts_with_certificate": int(agg.get("hosts_with_certificate", 0)),
            # The tri-states are emitted whole, zeros included, so a search
            # never needs a "field absent" case and cannot read a missing
            # unknown count as zero by accident.
            "key_vulnerable_true": k_true,
            "key_vulnerable_false": k_false,
            "key_vulnerable_unknown": k_unknown,
            "beyond_milestone_true": b_true,
            "beyond_milestone_false": b_false,
            "beyond_milestone_unknown": b_unknown,
            "self_resolving_via_rotation": int(agg.get("self_resolving_via_rotation", 0)),
            "intervention_required": int(agg.get("intervention_required", 0)),
            "pqc_indicators_observed": int(agg.get("pqc_indicators_observed", 0)),
            "key_algorithms": _counts(agg.get("key_algorithms")),
            "signature_algorithms": _counts(agg.get("signature_algorithms")),
            "validity_days_buckets": _counts(agg.get("validity_days_buckets")),
            "rotation_bands": _counts(agg.get("rotation_bands")),
            "intervention_expiry_years": _counts(agg.get("intervention_expiry_years")),
            "issuers": _counts(agg.get("issuers")),
            "rotation_stats": agg.get("rotation_stats"),
            "min_bucket_size": policy.get("min_bucket_size"),
            "threshold_source": policy.get("threshold_source"),
        })
        out.append(event)
    return out


def _score_events(doc: dict, export_id: str) -> list[dict]:
    policy = doc.get("disclosure_policy") or {}
    out = []
    for sector, agg in sorted((doc.get("sectors") or {}).items()):
        # The composite inherits the weaker of its inputs, and one input is the
        # sector horizon, an assumption. The label says so on every event.
        event = _base(export_id, "hndl_sector_scores.json", doc, "inference")
        event.update({
            "sector": sector,
            "model_version": doc.get("model_version"),
            "n": int(agg.get("n", 0)),
            "score_mean": agg.get("score_mean"),
            "score_min": agg.get("score_min"),
            "score_max": agg.get("score_max"),
            "band_distribution": _counts(agg.get("band_distribution")),
            "confidentiality_horizon_years": agg.get("confidentiality_horizon_years"),
            "horizon_provenance": "assumption",
            "exposure_years_beyond_milestone": agg.get("exposure_years_beyond_milestone"),
            "min_bucket_size": policy.get("min_bucket_size"),
            "threshold_source": policy.get("threshold_source"),
        })
        out.append(event)
    return out


def _key_events(doc: dict, export_id: str) -> list[dict]:
    out = []
    for sector, agg in sorted((doc.get("sectors") or {}).items()):
        counts = _counts(agg.get("counts"))
        event = _base(export_id, "key_inventory.json", doc,
                      str(doc.get("provenance", "reported")))
        event.update({
            "sector": sector,
            "modality": doc.get("modality"),
            "milestone": agg.get("milestone"),
            "keys_observed": int(agg.get("keys_observed", 0)),
            "quantum_vulnerable_true": counts.get("quantum_vulnerable_true", 0),
            "quantum_vulnerable_false": counts.get("quantum_vulnerable_false", 0),
            "quantum_vulnerable_unknown": counts.get("quantum_vulnerable_unknown", 0),
            "no_expiry_set": counts.get("no_expiry_set", 0),
            "outlives_milestone": counts.get("outlives_milestone", 0),
            "expires_before_milestone": counts.get("expires_before_milestone", 0),
            "rotation_policy_present": counts.get("rotation_policy_present", 0),
            "rotation_policy_absent": counts.get("rotation_policy_absent", 0),
            "rotation_policy_unknown": counts.get("rotation_policy_unknown", 0),
            "hsm_backed": counts.get("hsm_backed", 0),
            "vulnerable_by_purpose": {k.removeprefix("vulnerable_purpose_"): v
                                      for k, v in counts.items()
                                      if k.startswith("vulnerable_purpose_")},
            "key_families": _counts(agg.get("key_families")),
            "purposes": _counts(agg.get("purposes")),
        })
        out.append(event)
    return out


def _crosscheck_events(doc: dict, export_id: str) -> list[dict]:
    result = doc.get("result") or {}
    event = _base(export_id, "estate_completeness.json", doc,
                  str(doc.get("provenance", "measured")))
    event.update({
        "check": doc.get("check", "estate_completeness"),
        "reported_hosts": result.get("reported_hosts"),
        "publicly_logged_hosts": result.get("publicly_logged_hosts"),
        "in_both": result.get("in_both"),
        "publicly_logged_not_in_reported_set": result.get("publicly_logged_not_in_reported_set"),
        "reported_not_publicly_logged": result.get("reported_not_publicly_logged"),
        "public_coverage_of_reported_set": result.get("public_coverage_of_reported_set"),
    })
    return [event]


_CAPABILITY_FIELDS = ("library", "version", "verdict", "reason", "threshold",
                      "threshold_provenance", "rows", "devices")


def _capability_events(doc: dict, export_id: str) -> list[dict]:
    totals = doc.get("totals") or {}
    out = []
    for finding in doc.get("findings") or []:
        event = _base(export_id, "pqc_capability.json", doc,
                      str(doc.get("provenance", "measured")))
        event.update({k: finding.get(k) for k in _CAPABILITY_FIELDS})
        event.update({
            "interpretation_provenance": doc.get("interpretation_provenance", "inference"),
            "inventory_file": doc.get("source_file"),
            "rows_in_export": totals.get("rows_in_export"),
            "distinct_devices_in_export": totals.get("distinct_devices_in_export"),
        })
        out.append(event)
    return out


def _selection_events(doc: dict, export_id: str) -> list[dict]:
    source = doc.get("source") or {}
    cls = doc.get("classification") or {}
    event = _base(export_id, "selection_manifest.json", doc,
                  str(doc.get("provenance", "measured")))
    event.update({
        "ranking_file": source.get("file_name"),
        # Prefixes, as the report prints them. The full hashes stay in the
        # committed manifest, the one place the guard admits them.
        "ranking_sha256_prefix": str(source.get("file_sha256") or "")[:16] or None,
        "rules_file": cls.get("rules_file"),
        "rules_sha256_prefix": str(cls.get("rules_sha256") or "")[:16] or None,
        "rows_in_scope": source.get("rows_in_scope"),
        "filters": doc.get("filters"),
        "sector_counts": _counts(doc.get("sector_counts")),
        "undersized_sectors": list(doc.get("undersized_sectors") or []),
        "min_bucket_size": doc.get("min_bucket_size"),
        "unclassified": cls.get("unclassified"),
        "ambiguous_domains": cls.get("ambiguous_domains"),
        "rule_collisions": _counts(cls.get("rule_collisions")),
        "known_bias": doc.get("known_bias"),
        "bias_provenance": doc.get("bias_provenance", "inference"),
    })
    return [event]


_BUILDERS: dict[str, tuple[str, Callable[[dict, str], list[dict]]]] = {
    "selection_manifest.json": (ST_SELECTION, _selection_events),
    "sectors.json": (ST_SECTOR, _sector_events),
    "hndl_sector_scores.json": (ST_SCORE, _score_events),
    "key_inventory.json": (ST_KEYS, _key_events),
    "estate_completeness.json": (ST_CROSSCHECK, _crosscheck_events),
    "pqc_capability.json": (ST_CAPABILITY, _capability_events),
}


def _envelope(sourcetype: str, source: str, event: dict, time: float | None,
              index: str | None) -> dict:
    env: dict[str, Any] = {"sourcetype": sourcetype, "source": source, "event": event}
    if time is not None:
        env["time"] = time
    if index:
        env["index"] = index
    # No `host` field. HEC fills it from the token or the receiver, and a value
    # set here would be a hostname in a payload, which the guard refuses.
    return env


def build_events(agg_dir: Path | None = None, index: str | None = None,
                 export_id: str | None = None,
                 now: dt.datetime | None = None) -> list[dict]:
    """Every HEC envelope for the artefacts in `agg_dir`, run event last.

    Raises DisclosureViolation if any envelope fails the guard, and nothing is
    returned in that case: the caller writes or sends all of them or none.
    """
    agg_dir = agg_dir or AGG_DIR
    export_id = export_id or uuid.uuid4().hex
    now = now or dt.datetime.now(dt.UTC)
    if index is not None and not _INDEX_SHAPE.fullmatch(index):
        raise ConfigError(f"index {index!r} is not a Splunk index name")

    envelopes: list[dict] = []
    exported: list[dict] = []
    skipped: list[dict] = []
    sectors_doc: dict | None = None

    for path in sorted(agg_dir.glob("*.json")):
        name = path.name
        if name not in _BUILDERS:
            skipped.append({"artifact": name, "reason": NOT_EXPORTED.get(
                name, "not an artefact this exporter maps")})
            continue
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ConfigError(f"{name} cannot be read ({type(exc).__name__})") from exc
        if not isinstance(doc, dict):
            raise ConfigError(f"{name} does not hold a JSON object")
        if name == "sectors.json":
            sectors_doc = doc
        sourcetype, builder = _BUILDERS[name]
        events = builder(doc, export_id)
        time = _epoch(doc.get("generated_at"))
        for event in events:
            envelopes.append(_envelope(sourcetype, name, event, time, index))
        exported.append({"artifact": name, "sourcetype": sourcetype,
                         "generated_at": doc.get("generated_at"),
                         "events": len(events)})

    policy = (sectors_doc or {}).get("disclosure_policy") or {}
    exported_at = now.isoformat()
    run = {
        "schema": SCHEMA,
        "export_id": export_id,
        "ananke_version": __version__,
        "exported_at": exported_at,
        "provenance": "measured",
        "artifacts": exported,
        "skipped": skipped,
        "event_count": len(envelopes),
        "milestone": ((sectors_doc or {}).get("milestone") or {}).get("date"),
        "modality": (sectors_doc or {}).get("modality"),
        "disclosure": {
            "granularity": policy.get("granularity"),
            "min_bucket_size": policy.get("min_bucket_size"),
            "min_bucket_counts": policy.get("min_bucket_counts"),
            "threshold_source": policy.get("threshold_source"),
            "first_party_estate": policy.get("first_party_estate"),
            "suppressed_sectors": list(policy.get("suppressed_sectors") or []),
        },
    }
    envelopes.append(_envelope(ST_RUN, SOURCE_RUN, run, _epoch(exported_at), index))

    # Each envelope alone, so the error names the one that failed. The guard
    # also sees the envelope fields, not only the event body.
    for i, env in enumerate(envelopes):
        assert_no_host_identifiers(env, f"$[{i}]")
    return envelopes


def batch_body(envelopes: Iterable[dict]) -> bytes:
    """Newline-separated JSON objects, the batching form HEC accepts."""
    return "\n".join(json.dumps(e, sort_keys=True, separators=(",", ":"))
                     for e in envelopes).encode("utf-8") + b"\n"


def write_batch(envelopes: list[dict], out: Path) -> Path:
    """Write the batch atomically: a partial file never takes the final name."""
    out.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=out.parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(batch_body(envelopes))
        os.replace(tmp, out)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return out


def read_batch(path: Path) -> list[dict]:
    """Read a batch file back and hold every line to the rules it was written under.

    The file may have been edited since it was written, which is the point of
    reviewing it. A line that is not an ananke envelope, or that fails the
    guard, refuses the whole file.
    """
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"{path.name} cannot be read ({type(exc).__name__})") from exc
    envelopes = []
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            env = json.loads(line)
        except ValueError as exc:
            raise ConfigError(f"{path.name} line {number} is not JSON") from exc
        if (not isinstance(env, dict) or env.get("sourcetype") not in SOURCETYPES
                or not isinstance(env.get("event"), dict)
                or env["event"].get("schema") != SCHEMA):
            raise ConfigError(f"{path.name} line {number} is not an {SCHEMA} envelope")
        if "index" in env and not (isinstance(env["index"], str)
                                   and _INDEX_SHAPE.fullmatch(env["index"])):
            raise ConfigError(f"{path.name} line {number} names an invalid index")
        assert_no_host_identifiers(env, f"line {number}")
        envelopes.append(env)
    if not envelopes:
        raise ConfigError(f"{path.name} holds no events")
    return envelopes


# --------------------------------------------------------------------------- #
# Receiver configuration
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class HecConfig:
    event_url: str
    health_url: str
    token: str | None
    ca_bundle: str | None


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def parse_url(raw: str, allow_http_loopback: bool = False) -> tuple[str, str]:
    """Validate the receiver URL and return (event URL, health URL)."""
    if not raw or any(c.isspace() for c in raw) or not raw.isprintable():
        raise ConfigError("ANANKE_HEC_URL is empty or carries whitespace or control "
                          "characters")
    parts = urlsplit(raw)
    host = parts.hostname or ""
    if parts.scheme == "http":
        if not (allow_http_loopback and _is_loopback(host)):
            raise ConfigError("ANANKE_HEC_URL must be https; plain http is allowed only "
                              "to a loopback address with ANANKE_HEC_ALLOW_HTTP_LOOPBACK=1")
    elif parts.scheme != "https":
        raise ConfigError("ANANKE_HEC_URL must be an https URL")
    if not host:
        raise ConfigError("ANANKE_HEC_URL has no host")
    if "@" in parts.netloc:
        raise ConfigError("ANANKE_HEC_URL carries credentials; the token goes in "
                          "ANANKE_HEC_TOKEN or ANANKE_HEC_TOKEN_FILE")
    if parts.query or parts.fragment:
        raise ConfigError("ANANKE_HEC_URL carries a query string or fragment; a "
                          "token must never travel in a URL")
    try:
        _ = parts.port  # urllib validates the port only when it is read
    except ValueError as exc:
        raise ConfigError("ANANKE_HEC_URL has an invalid port") from exc
    path = parts.path.rstrip("/")
    if path == "":
        path = "/services/collector/event"
    if path not in HEC_EVENT_PATHS:
        raise ConfigError(f"ANANKE_HEC_URL path {parts.path!r} is not an HEC event "
                          f"endpoint; use one of {', '.join(HEC_EVENT_PATHS)}")
    event = urlunsplit((parts.scheme, parts.netloc, path, "", ""))
    health = urlunsplit((parts.scheme, parts.netloc, HEC_HEALTH_PATH, "", ""))
    return event, health


def _check_token(token: str, origin: str) -> str:
    if not _TOKEN_SHAPE.fullmatch(token):
        # Length only. A fragment of a secret in a log line is a leaked secret.
        raise ConfigError(f"the token from {origin} fails the shape check "
                          f"({len(token)} characters; printable ASCII without "
                          "whitespace expected); it is refused, not trimmed")
    return token


def _token_from_file(path_str: str) -> str:
    path = Path(path_str)
    try:
        info = path.stat()
    except OSError as exc:
        raise ConfigError("ANANKE_HEC_TOKEN_FILE cannot be read") from exc
    if not stat.S_ISREG(info.st_mode):
        raise ConfigError("ANANKE_HEC_TOKEN_FILE is not a regular file")
    if os.name == "posix" and info.st_mode & 0o077:
        raise ConfigError("ANANKE_HEC_TOKEN_FILE grants group or others some "
                          "access; chmod 600 it first")
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError("ANANKE_HEC_TOKEN_FILE cannot be read") from exc
    # One trailing newline is how a text file ends, not part of the value.
    # Anything else that is whitespace is refused, as from the environment.
    if raw.endswith("\r\n"):
        raw = raw[:-2]
    elif raw.endswith("\n"):
        raw = raw[:-1]
    return _check_token(raw, "ANANKE_HEC_TOKEN_FILE")


def config_from_env(env: dict[str, str] | None = None,
                    require_token: bool = True) -> HecConfig:
    source = os.environ if env is None else env
    allow_http = source.get("ANANKE_HEC_ALLOW_HTTP_LOOPBACK", "") == "1"
    event_url, health_url = parse_url(source.get("ANANKE_HEC_URL", ""), allow_http)

    token_env = source.get("ANANKE_HEC_TOKEN")
    token_file = source.get("ANANKE_HEC_TOKEN_FILE")
    if token_env and token_file:
        raise ConfigError("set ANANKE_HEC_TOKEN or ANANKE_HEC_TOKEN_FILE, not both")
    token = None
    if token_env:
        token = _check_token(token_env, "ANANKE_HEC_TOKEN")
    elif token_file:
        token = _token_from_file(token_file)
    if require_token and token is None:
        raise ConfigError("no token: set ANANKE_HEC_TOKEN_FILE to a 0600 file, or "
                          "ANANKE_HEC_TOKEN")

    ca = source.get("ANANKE_HEC_CA_BUNDLE") or None
    if ca is not None:
        if not Path(ca).is_file():
            raise ConfigError("ANANKE_HEC_CA_BUNDLE does not name a file")
        try:
            ssl.create_default_context(cafile=ca)
        except (OSError, ssl.SSLError) as exc:
            raise ConfigError("ANANKE_HEC_CA_BUNDLE holds no usable CA certificate "
                              f"({type(exc).__name__})") from exc
    return HecConfig(event_url, health_url, token, ca)


# --------------------------------------------------------------------------- #
# Transport
# --------------------------------------------------------------------------- #
class _RefuseRedirect(urlrequest.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        raise urlerror.HTTPError(req.full_url, code,
                                 f"redirect refused ({code})", headers, fp)


def safe_origin(url: str) -> str:
    """scheme://host[:port]/path, for log lines and error messages."""
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc.rsplit("@", 1)[-1], parts.path, "", ""))


def _opener(cfg: HecConfig) -> urlrequest.OpenerDirector:
    context = ssl.create_default_context(cafile=cfg.ca_bundle)
    return urlrequest.build_opener(urlrequest.HTTPSHandler(context=context),
                                   _RefuseRedirect())


def _explain(exc: BaseException) -> str:
    if isinstance(exc, urlerror.HTTPError):
        if 300 <= exc.code < 400:
            return f"HTTP {exc.code}: a redirect, refused rather than followed"
        hint = _STATUS_HINTS.get(exc.code, "the receiver refused the request")
        return f"HTTP {exc.code}: {hint}"
    reason = getattr(exc, "reason", exc)
    if isinstance(reason, ssl.SSLCertVerificationError):
        return ("the receiver's certificate is not trusted; point ANANKE_HEC_CA_BUNDLE "
                "at the CA that issued it (verification is never switched off)")
    if isinstance(reason, ssl.SSLError):
        return f"TLS failed ({type(reason).__name__})"
    return ("unreachable: check the address, the port, and any firewall between this "
            f"host and the receiver ({type(reason).__name__})")


def _batches(envelopes: list[dict]) -> list[bytes]:
    out: list[bytes] = []
    current: list[bytes] = []
    size = 0
    for env in envelopes:
        line = json.dumps(env, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if current and (size + len(line) + 1 > MAX_BATCH_BYTES
                        or len(current) >= MAX_BATCH_EVENTS):
            out.append(b"\n".join(current) + b"\n")
            current, size = [], 0
        current.append(line)
        size += len(line) + 1
    if current:
        out.append(b"\n".join(current) + b"\n")
    return out


def send(envelopes: list[dict], cfg: HecConfig,
         opener: urlrequest.OpenerDirector | None = None) -> int:
    """POST the envelopes in batches. Returns the number of events delivered.

    Stops at the first refused batch and raises DeliveryError naming how many
    batches were delivered before it, so a partial delivery is visible.
    """
    if not cfg.token:
        raise ConfigError("sending needs a token")
    opener = opener or _opener(cfg)
    origin = safe_origin(cfg.event_url)
    batches = _batches(envelopes)
    headers = {
        "Authorization": f"Splunk {cfg.token}",
        "Content-Type": "application/json",
        "User-Agent": f"ananke/{__version__}",
    }
    delivered = 0
    for number, body in enumerate(batches, 1):
        req = urlrequest.Request(cfg.event_url, data=body, method="POST", headers=headers)
        try:
            with opener.open(req, timeout=TIMEOUT_S) as resp:
                status = resp.status
        except (urlerror.URLError, OSError) as exc:
            log.error("event=hec_failed origin=%s batch=%d/%d", origin, number, len(batches))
            raise DeliveryError(f"{origin}: batch {number} of {len(batches)} failed, "
                                f"{number - 1} delivered before it. {_explain(exc)}") from None
        if not 200 <= status < 300:
            raise DeliveryError(f"{origin}: batch {number} returned HTTP {status}")
        delivered += body.count(b"\n")
    log.info("event=hec_delivered origin=%s batches=%d events=%d",
             origin, len(batches), delivered)
    return delivered


def check(cfg: HecConfig, opener: urlrequest.OpenerDirector | None = None) -> str:
    """GET the health endpoint, without the token. Returns a one-line verdict.

    A preflight for the path before any data moves: a new sender meets a
    default-deny firewall, an untrusted certificate or a stopped input before
    it meets the token, and none of those needs the token to find out.
    """
    opener = opener or _opener(cfg)
    origin = safe_origin(cfg.health_url)
    req = urlrequest.Request(cfg.health_url, method="GET",
                             headers={"User-Agent": f"ananke/{__version__}"})
    try:
        with opener.open(req, timeout=TIMEOUT_S) as resp:
            status = resp.status
    except urlerror.HTTPError as exc:
        if exc.code == 503:
            raise DeliveryError(f"{origin}: reachable, TLS trusted, HEC unhealthy "
                                "(HTTP 503)") from None
        raise DeliveryError(f"{origin}: reachable, TLS trusted, health refused with "
                            f"HTTP {exc.code}") from None
    except (urlerror.URLError, OSError) as exc:
        raise DeliveryError(f"{origin}: {_explain(exc)}") from None
    return f"{origin}: reachable, TLS trusted, HTTP {status}"


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def _default_out(now: dt.datetime) -> Path:
    return EXPORT_DIR / f"splunk-hec-{now.strftime('%Y%m%dT%H%M%SZ')}.json"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Export the committed aggregates to Splunk HEC, or to a file")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", nargs="?", const="", type=str, metavar="PATH",
                      help="write the HEC batch to a file (default exports/splunk-hec-"
                           "<UTC time>.json); no network")
    mode.add_argument("--send", action="store_true",
                      help="build the events and POST them to ANANKE_HEC_URL")
    mode.add_argument("--send-file", type=Path, metavar="PATH",
                      help="POST a batch file written by --out, after re-guarding it")
    mode.add_argument("--check", action="store_true",
                      help="GET the HEC health endpoint without the token; no data")
    mode.add_argument("--dry-run", action="store_true",
                      help="print the events; write and send nothing")
    p.add_argument("--aggregates", type=Path, default=None,
                   help="directory to read (default data/aggregates)")
    p.add_argument("--index", default=None,
                   help="Splunk index for every event (default ANANKE_HEC_INDEX, else "
                        "the token's default index)")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)-7s %(message)s")

    index = args.index or os.environ.get("ANANKE_HEC_INDEX") or None
    now = dt.datetime.now(dt.UTC)
    try:
        if args.check:
            print(check(config_from_env(require_token=False)))
            return 0
        if args.send_file is not None:
            cfg = config_from_env()
            envelopes = read_batch(args.send_file)
            if args.index:
                raise ConfigError("--index does not apply to --send-file: the file "
                                  "already says where each event goes")
            delivered = send(envelopes, cfg)
            print(f"delivered {delivered} events from {args.send_file.name}")
            return 0
        envelopes = build_events(args.aggregates, index=index, now=now)
        if args.dry_run:
            for env in envelopes:
                print(json.dumps(env, indent=2, sort_keys=True))
            return 0
        if args.out is not None:
            out = Path(args.out) if args.out else _default_out(now)
            write_batch(envelopes, out)
            print(f"wrote {len(envelopes)} events to {out}")
            return 0
        cfg = config_from_env()
        delivered = send(envelopes, cfg)
        print(f"delivered {delivered} events")
        return 0
    except ConfigError as exc:
        log.error("%s", exc)
        return 2
    except DisclosureViolation as exc:
        log.error("refused by the disclosure guard, nothing written or sent: %s", exc)
        return 3
    except DeliveryError as exc:
        log.error("%s", exc)
        return 4


if __name__ == "__main__":
    raise SystemExit(main())
