"""Issuance cadence per name, read from the history the collector keeps (T31).

`docs/ROTATION-CADENCE.md` argues that how an estate replaces its certificates
says more about its readiness for a change of algorithm than the algorithms it
uses today. Since 0.17.0 the collector keeps each host's issuance history as
metadata: dates, serial and issuing CA, one row per serial. This module turns a
history into one cadence class per name and the sector counts the aggregate
publishes.

Three measures, each chosen so that a rule change does not read as a change in
the estate:

- The interval between successive renewals, divided by the validity ceiling in
  force when the earlier certificate was issued. The CA/Browser Forum lowers the
  ceiling on a published schedule (SC-081v3), so a band in absolute days would
  show every estate improving in March 2026 without anyone changing anything.
- The dispersion of the renewal fraction: the interval divided by the lifetime
  of the certificate it replaced. An automated client that renews a 90-day
  certificate after 60 days keeps a fraction near 0.67 when the ceiling falls
  from 398 to 200 days, and so does a person who renews a yearly certificate a
  month before it expires. The ratio to the ceiling would double for the first
  at the step and read a rule change as irregularity.
- Lapses: stretches of at least a day inside the window when no certificate for
  the name was valid. A lapse is the one trace in the log that a change failed
  to happen in time.

The classes, decided in this order:

- `no_reissuance`: no renewal inside the window. A stagnant estate, a name
  first certified recently and a name that left public CAs look the same, so
  they share one class and none of them is counted as manual.
- `lapsed`: renewed at least once, with a lapse inside the window, including
  one still open when the record was collected.
- `irregular`: at least two renewals, and the renewal fraction varies more than
  the dispersion limit allows.
- `short`: the median interval is at most half the ceiling.
- `near_ceiling`: the rest, names renewed regularly close to the ceiling.

What a class cannot say is in `docs/ROTATION-CADENCE.md`: CT records issuance,
not deployment, and a provider that renews for its customers shows its own
automation. The thresholds are this project's judgement until they are
calibrated against an estate whose automation is known.
"""

from __future__ import annotations

import datetime as dt
import statistics
from collections import Counter
from dataclasses import dataclass, field

# Maximum validity of a publicly trusted TLS certificate by issuance date:
# CA/Browser Forum Ballot 193 from 2018-03-01, SC-31 from 2020-09-01, and the
# SC-081v3 schedule from 2026-03-15. An issuance before the first date has no
# ceiling here, and an interval that starts there is left out.
CEILINGS: tuple[tuple[dt.date, int], ...] = (
    (dt.date(2018, 3, 1), 825),
    (dt.date(2020, 9, 1), 398),
    (dt.date(2026, 3, 15), 200),
    (dt.date(2027, 3, 15), 100),
    (dt.date(2029, 3, 15), 47),
)

CLASSES = ("short", "near_ceiling", "irregular", "lapsed", "no_reissuance")


@dataclass(frozen=True)
class CadenceRules:
    """The parameters every published cadence count was computed with."""

    window_days: int = 730
    merge_days: float = 1.0
    lapse_min_days: float = 1.0
    short_max_ratio: float = 0.5
    dispersion_max: float = 0.25

    def as_dict(self) -> dict:
        return {
            "window_days": self.window_days,
            "merge_days": self.merge_days,
            "lapse_min_days": self.lapse_min_days,
            "short_max_ratio": self.short_max_ratio,
            "dispersion_max": self.dispersion_max,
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
class _Event:
    """One renewal: the issuances that started within `merge_days` of each other."""

    start: dt.datetime
    end: dt.datetime
    lifetime_days: float


@dataclass
class NameCadence:
    """What one name's history says, before anything is aggregated."""

    cadence_class: str
    intervals_days: list[float] = field(default_factory=list)
    ratios: list[float] = field(default_factory=list)
    fractions: list[float] = field(default_factory=list)
    lapse_days: list[float] = field(default_factory=list)
    lapsed_since_step: bool = False
    history_cut_inside_window: bool = False

    @property
    def dispersion(self) -> float | None:
        """Coefficient of variation of the renewal fraction, two renewals or more."""
        if len(self.fractions) < 2:
            return None
        mean = statistics.fmean(self.fractions)
        return statistics.pstdev(self.fractions) / mean if mean > 0 else None


def _days(delta: dt.timedelta) -> float:
    return delta.total_seconds() / 86400


def _events(rows: list[dict], rules: CadenceRules, as_of: dt.datetime) -> list[_Event]:
    spans = []
    for row in rows:
        born, dies = parse_when(row.get("not_before")), parse_when(row.get("not_after"))
        if born is None or dies is None or dies <= born or born > as_of:
            continue
        spans.append((born, dies))
    spans.sort()
    events: list[_Event] = []
    for born, dies in spans:
        if events and _days(born - events[-1].start) <= rules.merge_days:
            last = events[-1]
            last.end = max(last.end, dies)
            last.lifetime_days = max(last.lifetime_days, _days(dies - born))
            continue
        events.append(_Event(born, dies, _days(dies - born)))
    return events


def name_cadence(rows: list[dict], as_of: dt.datetime,
                 rules: CadenceRules | None = None, truncated: bool = False) -> NameCadence | None:
    """Classify one name's issuance history as of its collection time.

    Returns None when no row has readable dates, so the caller can count the
    name as one without history rather than as one that never renews.
    """
    rules = rules or CadenceRules()
    events = _events(rows, rules, as_of)
    if not events:
        return None
    window_start = as_of - dt.timedelta(days=rules.window_days)
    result = NameCadence(cadence_class="no_reissuance")
    result.history_cut_inside_window = truncated and events[0].start > window_start

    step = last_step_before(as_of.date())
    covered_until = events[0].end
    lapses: list[tuple[dt.datetime, dt.datetime]] = []
    for previous, current in zip(events, events[1:], strict=False):
        if _days(current.start - covered_until) >= rules.lapse_min_days:
            lapses.append((covered_until, current.start))
        covered_until = max(covered_until, current.end)
        if current.start < window_start:
            continue
        ceiling = ceiling_on(previous.start.date())
        if ceiling is None:
            continue
        interval = _days(current.start - previous.start)
        result.intervals_days.append(interval)
        result.ratios.append(interval / ceiling)
        if previous.lifetime_days > 0:
            result.fractions.append(interval / previous.lifetime_days)
    if _days(as_of - covered_until) >= rules.lapse_min_days:
        lapses.append((covered_until, as_of))
    since_step = False
    for began, ended in lapses:
        if ended <= window_start:
            continue
        result.lapse_days.append(_days(ended - max(began, window_start)))
        since_step = since_step or (step is not None and began.date() >= step)

    if not result.intervals_days:
        result.cadence_class = "no_reissuance"
    elif result.lapse_days:
        result.cadence_class = "lapsed"
    elif (result.dispersion or 0.0) > rules.dispersion_max:
        result.cadence_class = "irregular"
    elif statistics.median(result.ratios) <= rules.short_max_ratio:
        result.cadence_class = "short"
    else:
        result.cadence_class = "near_ceiling"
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
    name_interval_days: list[float] = field(default_factory=list)
    name_ratios: list[float] = field(default_factory=list)
    name_fractions: list[float] = field(default_factory=list)
    name_dispersions: list[float] = field(default_factory=list)
    names_lapsed_since_step: int = 0
    names_history_cut_inside_window: int = 0

    def add(self, cadence: NameCadence | None) -> None:
        if cadence is None:
            self.names_without_history += 1
            return
        self.names_in_scope += 1
        self.classes[cadence.cadence_class] += 1
        if cadence.intervals_days:
            self.name_interval_days.append(statistics.median(cadence.intervals_days))
            self.name_ratios.append(statistics.median(cadence.ratios))
        if cadence.fractions:
            self.name_fractions.append(statistics.median(cadence.fractions))
        if cadence.dispersion is not None:
            self.name_dispersions.append(cadence.dispersion)
        self.names_lapsed_since_step += cadence.lapsed_since_step
        self.names_history_cut_inside_window += cadence.history_cut_inside_window

    def as_dict(self) -> dict:
        return {
            "names_in_scope": self.names_in_scope,
            "names_without_history": self.names_without_history,
            "classes": {name: self.classes.get(name, 0) for name in CLASSES},
            "median_interval_days": _median(self.name_interval_days, 1),
            "median_interval_to_ceiling": _median(self.name_ratios),
            "median_renewal_fraction": _median(self.name_fractions),
            "median_dispersion": _median(self.name_dispersions),
            "names_lapsed_since_last_step": self.names_lapsed_since_step,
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
