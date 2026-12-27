"""Issuance cadence per name, read from the history the collector keeps (T31).

`docs/ROTATION-CADENCE.md` argues that how an estate replaces its certificates
says more about its readiness for a change of algorithm than the algorithms it
uses today. Since 0.17.0 the collector keeps each host's issuance history as
metadata: dates, serial and issuing CA, one row per serial. This module turns a
history into one class per name and the sector counts the aggregate publishes.

Until 0.20.0 the module measured the interval between successive issuances.
A name often carries several certificates at once, issued for different
servers, by a CDN or by a hosting provider, and their issuances interleave, so
the intervals came out at days and the classes read the mix as irregular
renewal. Since 0.20.0 the module reads coverage instead: the days on which at
least one certificate naming the name was valid.

- Coverage. The union of the validity periods of every certificate naming the
  name. Certificates that start within a day of each other are one issuance,
  so an RSA and an ECDSA certificate issued together renew the name once.
- Renewal. An issuance that ends after the coverage built so far. One that
  ends inside it changes nothing and is counted as parallel.
- Headroom. For each renewal, the days the coverage still had to run when the
  new certificate started. A renewal after a gap has negative headroom, the
  length of the gap.
- Lapse. A gap of at least a day in the coverage, including one still open
  when the record was collected.

A renewal is late when it starts with less than a week of coverage left and
less than a quarter of the lifetime of the certificate it takes over from. The
week is what matters for certificates of a month or more; the quarter keeps a
six-day certificate renewed at half its life from reading as late. Neither
moves with the validity ceiling, so the cuts of the CA/Browser Forum change how
often an estate renews and not its class.

The classes, decided in this order:

- `no_reissuance`: no renewal inside the window. A stagnant estate, a name
  first certified recently and a name that left public CAs look the same, so
  they share one class and none of them is counted as manual.
- `lapsed`: renewed at least once inside the window, with a lapse inside it,
  including one still open when the record was collected.
- `last_minute`: no lapse, and at least one late renewal.
- `ahead`: the rest, names whose every renewal in the window left a margin.

Coverage counts a name as covered while any certificate naming it is valid,
so a lapse in one of several parallel streams does not show, and headroom is
measured against the longest-running certificate. The lapses are therefore a
lower bound and the headroom an upper bound. What a class cannot say is in
`docs/ROTATION-CADENCE.md`: CT records issuance, not deployment, and a provider
that renews for its customers shows its own automation. The thresholds are this
project's judgement until they are calibrated against an estate whose
automation is known (T33).
"""

from __future__ import annotations

import datetime as dt
import statistics
from collections import Counter
from dataclasses import dataclass, field

# Maximum validity of a publicly trusted TLS certificate by issuance date:
# CA/Browser Forum Ballot 193 from 2018-03-01, SC-31 from 2020-09-01, and the
# SC-081v3 schedule from 2026-03-15. Since 0.20.0 no class depends on it: the
# schedule dates the last cut before collection, for the lapses counted since.
CEILINGS: tuple[tuple[dt.date, int], ...] = (
    (dt.date(2018, 3, 1), 825),
    (dt.date(2020, 9, 1), 398),
    (dt.date(2026, 3, 15), 200),
    (dt.date(2027, 3, 15), 100),
    (dt.date(2029, 3, 15), 47),
)

CLASSES = ("ahead", "last_minute", "lapsed", "no_reissuance")


@dataclass(frozen=True)
class CadenceRules:
    """The parameters every published cadence count was computed with."""

    window_days: int = 730
    merge_days: float = 1.0
    lapse_min_days: float = 1.0
    late_max_days: float = 7.0
    late_max_share: float = 0.25

    def as_dict(self) -> dict:
        return {
            "method": "coverage",
            "window_days": self.window_days,
            "merge_days": self.merge_days,
            "lapse_min_days": self.lapse_min_days,
            "late_max_days": self.late_max_days,
            "late_max_share": self.late_max_share,
            "ceilings": {d.isoformat(): days for d, days in CEILINGS},
            "classes": list(CLASSES),
        }


def ceiling_on(day: dt.date) -> int | None:
    """The validity ceiling in days for a certificate issued on `day`."""
    found = None
    for start, days in CEILINGS:
        if day >= start:
            found = days
    return found


def last_step_before(day: dt.date) -> dt.date | None:
    """The most recent date on or before `day` at which the ceiling changed."""
    found = None
    for start, _days in CEILINGS:
        if start <= day:
            found = start
    return found


def parse_when(value: object) -> dt.datetime | None:
    """A timestamp as an aware UTC datetime, or None when unreadable.

    crt.sh writes ISO 8601 without a zone and the log runs on UTC; the store
    writes `collected_at` with an offset. Both are accepted.
    """
    if not value:
        return None
    try:
        when = dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=dt.UTC)
    return when.astimezone(dt.UTC)


@dataclass
class _Issuance:
    """The certificates that started within `merge_days` of each other."""

    start: dt.datetime
    end: dt.datetime

    @property
    def lifetime_days(self) -> float:
        return _days(self.end - self.start)


@dataclass
class NameCadence:
    """What one name's history says, before anything is aggregated."""

    cadence_class: str
    headroom_days: list[float] = field(default_factory=list)
    late_renewals: int = 0
    lapse_days: list[float] = field(default_factory=list)
    parallel: int = 0
    lapsed_since_step: bool = False
    history_cut_inside_window: bool = False

    @property
    def least_headroom(self) -> float | None:
        """The closest a renewal in the window let the name come to expiry."""
        return min(self.headroom_days) if self.headroom_days else None


def _days(delta: dt.timedelta) -> float:
    return delta.total_seconds() / 86400


def _issuances(rows: list[dict], rules: CadenceRules, as_of: dt.datetime) -> list[_Issuance]:
    spans = []
    for row in rows:
        born, dies = parse_when(row.get("not_before")), parse_when(row.get("not_after"))
        if born is None or dies is None or dies <= born or born > as_of:
            continue
        spans.append((born, dies))
    spans.sort()
    issuances: list[_Issuance] = []
    for born, dies in spans:
        if issuances and _days(born - issuances[-1].start) <= rules.merge_days:
            issuances[-1].end = max(issuances[-1].end, dies)
            continue
        issuances.append(_Issuance(born, dies))
    return issuances


def name_cadence(rows: list[dict], as_of: dt.datetime,
                 rules: CadenceRules | None = None, truncated: bool = False) -> NameCadence | None:
    """Classify one name's issuance history as of its collection time.

    Returns None when no row has readable dates, so the caller can count the
    name as one without history rather than as one that never renews.
    """
    rules = rules or CadenceRules()
    issuances = _issuances(rows, rules, as_of)
    if not issuances:
        return None
    window_start = as_of - dt.timedelta(days=rules.window_days)
    result = NameCadence(cadence_class="no_reissuance")
    result.history_cut_inside_window = truncated and issuances[0].start > window_start

    covering = issuances[0]
    lapses: list[tuple[dt.datetime, dt.datetime]] = []
    for issue in issuances[1:]:
        inside = issue.start >= window_start
        if issue.end <= covering.end:
            result.parallel += inside
            continue
        headroom = _days(covering.end - issue.start)
        if -headroom >= rules.lapse_min_days:
            lapses.append((covering.end, issue.start))
        if inside:
            result.headroom_days.append(headroom)
            if (headroom < rules.late_max_days
                    and headroom < rules.late_max_share * covering.lifetime_days):
                result.late_renewals += 1
        covering = issue
    if _days(as_of - covering.end) >= rules.lapse_min_days:
        lapses.append((covering.end, as_of))

    step = last_step_before(as_of.date())
    since_step = False
    for began, ended in lapses:
        if ended <= window_start:
            continue
        result.lapse_days.append(_days(ended - max(began, window_start)))
        since_step = since_step or (step is not None and began.date() >= step)

    if not result.headroom_days:
        result.cadence_class = "no_reissuance"
    elif result.lapse_days:
        result.cadence_class = "lapsed"
    elif result.late_renewals:
        result.cadence_class = "last_minute"
    else:
        result.cadence_class = "ahead"
    # Counted for renewed names only: a name that was never renewed and whose
    # one certificate ran out is as likely retired as failed.
    result.lapsed_since_step = result.cadence_class == "lapsed" and since_step
    return result


def _median(values: list[float], places: int = 3) -> float | None:
    return round(statistics.median(values), places) if values else None


@dataclass
class SectorCadence:
    """Counts for one sector, built name by name."""

    names_in_scope: int = 0
    names_without_history: int = 0
    classes: Counter = field(default_factory=Counter)
    least_headroom: list[float] = field(default_factory=list)
    names_lapsed_since_step: int = 0
    names_with_parallel_certificates: int = 0
    names_history_cut_inside_window: int = 0

    def add(self, cadence: NameCadence | None) -> None:
        if cadence is None:
            self.names_without_history += 1
            return
        self.names_in_scope += 1
        self.classes[cadence.cadence_class] += 1
        if cadence.least_headroom is not None:
            self.least_headroom.append(cadence.least_headroom)
        self.names_lapsed_since_step += cadence.lapsed_since_step
        self.names_with_parallel_certificates += cadence.parallel > 0
        self.names_history_cut_inside_window += cadence.history_cut_inside_window

    def as_dict(self) -> dict:
        return {
            "names_in_scope": self.names_in_scope,
            "names_without_history": self.names_without_history,
            "classes": {name: self.classes.get(name, 0) for name in CLASSES},
            "median_least_headroom_days": _median(self.least_headroom, 1),
            "names_lapsed_since_last_step": self.names_lapsed_since_step,
            "names_with_parallel_certificates": self.names_with_parallel_certificates,
            "names_history_cut_inside_window": self.names_history_cut_inside_window,
        }


def sector_cadence(records: list[dict], min_bucket: int,
                   rules: CadenceRules | None = None,
                   is_collected=None) -> dict:
    """The cadence block of the sector aggregate.

    A sector is published when at least `min_bucket` names have a usable
    history: the minimum is counted on the names the counts describe, as the
    certificate counts are since 0.15.5. Records the run did not collect carry
    no information and are left out; collected records without a history are
    counted, so a run with `--no-history` shows itself.
    """
    rules = rules or CadenceRules()
    per_sector: dict[str, SectorCadence] = {}
    steps: set[str] = set()
    for rec in records:
        if is_collected is not None and not is_collected(rec):
            continue
        sector = rec.get("sector") or "unclassified"
        bucket = per_sector.setdefault(sector, SectorCadence())
        as_of = parse_when(rec.get("collected_at"))
        rows = rec.get("issuance_history") or []
        if as_of is None or not rows:
            bucket.add(None)
            continue
        cadence = name_cadence(rows, as_of, rules,
                               truncated=bool(rec.get("issuance_history_truncated")))
        bucket.add(cadence)
        step = last_step_before(as_of.date())
        if step is not None:
            steps.add(step.isoformat())
    published, suppressed = {}, []
    for sector, bucket in sorted(per_sector.items()):
        if bucket.names_in_scope < min_bucket:
            suppressed.append(sector)
            continue
        published[sector] = bucket.as_dict()
    return {
        "definition": rules.as_dict(),
        "min_bucket_size": min_bucket,
        "min_bucket_counts": "names_in_scope",
        "last_ceiling_step": sorted(steps),
        "suppressed_sectors": suppressed,
        "sectors": published,
    }
