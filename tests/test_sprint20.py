"""Sprint 20: cadence read from coverage.

Cadence counted the interval between successive issuances for a name. A name
often carries several certificates at once, for different servers, from a CDN
or from a hosting provider, and their issuances interleave, so the intervals
came out at days: the sector medians ranged from 2.9 to 70.3 days, where a
client renewing 90-day certificates renews every 60. The classes read the mix
as irregular renewal. Coverage asks what an outage would: on which days was no
certificate naming the name valid, and how close to that did each renewal
come. A certificate that ends inside the coverage already given is parallel and
changes nothing.

New names are read inside each test, so that against 0.19.0 every test fails on
its own.
"""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

from ananke.collectors import passive_cert, store
from ananke.reporting import build_report, html_report
from ananke.scoring import cadence

AS_OF = dt.datetime(2026, 12, 22, tzinfo=dt.UTC)
FMT = "%Y-%m-%dT%H:%M:%S"


def _day(y: int, m: int, d: int) -> dt.datetime:
    return dt.datetime(y, m, d, tzinfo=dt.UTC)


def _rows(spec: list[tuple[dt.datetime, float]]) -> list[dict]:
    """History rows as the collector stores them: crt.sh timestamps, no zone."""
    return [{"serial_number": f"{i:04x}", "not_before": born.strftime(FMT),
             "not_after": (born + dt.timedelta(days=life)).strftime(FMT),
             "entry_timestamp": born.strftime(FMT), "issuer_ca_id": 7}
            for i, (born, life) in enumerate(spec)]


def _every(start: dt.datetime, step: float, life: float,
           until: dt.datetime = AS_OF) -> list[tuple[dt.datetime, float]]:
    out, t = [], start
    while t <= until:
        out.append((t, life))
        t += dt.timedelta(days=step)
    return out


# An ACME client on 90-day certificates, and a yearly certificate bought for
# another server under the same name.
ACME = _every(_day(2024, 6, 1), 60, 90)
YEARLY = [(_day(2024, 3, 1), 397), (_day(2025, 3, 1), 397), (_day(2026, 3, 1), 397),
          (_day(2026, 12, 1), 199)]


# --- cadence from coverage -----------------------------------------------------------

def test_two_certificate_streams_on_one_name_are_not_read_as_renewals_days_apart():
    both = cadence.name_cadence(_rows(sorted(ACME + YEARLY)), AS_OF)
    # Before 0.20.0 the two streams interleaved into intervals of weeks and days.
    starts = sorted(born for born, _life in ACME + YEARLY if born >= AS_OF - dt.timedelta(730))
    gaps = [(b - a).days for a, b in zip(starts, starts[1:], strict=False)]
    assert min(gaps) < 30
    # Coverage sees a name that never came within 50 days of running out.
    assert both.cadence_class == "ahead"
    assert both.lapse_days == []
    assert round(both.least_headroom) == 52
    # Ten certificates ended inside coverage the other stream already gave.
    assert both.parallel == 10


def test_a_gap_in_one_stream_does_not_show_while_another_covers_the_name():
    broken = [(_day(2025, 1, 1), 90), (_day(2025, 5, 1), 90), (_day(2025, 9, 1), 90)]
    covering = [(_day(2024, 12, 1), 397), (_day(2025, 12, 1), 397)]
    result = cadence.name_cadence(_rows(sorted(broken + covering)), AS_OF)
    # The 90-day stream lapsed twice for a month; the yearly one never did.
    assert result.lapse_days == []
    assert result.cadence_class == "ahead"


def test_a_gap_in_every_stream_is_a_lapse_and_its_renewal_has_negative_headroom():
    spec = [(_day(2025, 1, 1), 200), (_day(2025, 1, 10), 150),   # both end by 2025-07-20
            (_day(2025, 8, 1), 200), (_day(2026, 2, 1), 200), (_day(2026, 8, 1), 200)]
    result = cadence.name_cadence(_rows(spec), AS_OF)
    assert result.cadence_class == "lapsed"
    assert [round(d) for d in result.lapse_days] == [12]
    assert round(result.least_headroom) == -12
    # The gap opened in July 2025, before the March 2026 cut.
    assert result.lapsed_since_step is False


def test_a_renewal_with_under_a_week_left_is_last_minute():
    spec = [(_day(2025, 1, 1), 365), (_day(2025, 12, 29), 200), (_day(2026, 7, 1), 200)]
    result = cadence.name_cadence(_rows(spec), AS_OF)
    assert [round(h) for h in result.headroom_days] == [3, 16]
    assert result.late_renewals == 1
    assert result.cadence_class == "last_minute"


def test_a_six_day_certificate_renewed_at_half_its_life_is_not_late():
    halfway = cadence.name_cadence(_rows(_every(_day(2026, 10, 1), 3, 6)), AS_OF)
    assert {round(h) for h in halfway.headroom_days} == {3}
    assert halfway.cadence_class == "ahead"
    # Renewed with one day of six left, the same client is late.
    late = cadence.name_cadence(_rows(_every(_day(2026, 10, 1), 5, 6)), AS_OF)
    assert late.cadence_class == "last_minute"


def test_the_definition_names_the_method_and_the_late_thresholds():
    definition = cadence.CadenceRules().as_dict()
    assert definition["method"] == "coverage"
    assert definition["late_max_days"] == 7.0 and definition["late_max_share"] == 0.25
    assert definition["classes"] == ["ahead", "last_minute", "lapsed", "no_reissuance"]
    assert "dispersion_max" not in definition and "short_max_ratio" not in definition


# --- the cadence block -------------------------------------------------------------

def _history_record(host: str, sector: str, spec) -> dict:
    return {"host": host, "sector": sector, "modality": "passive",
            "collected_at": AS_OF.isoformat(), "collection_status": store.COLLECTED,
            "certificates": [], "errors": [], "issuance_history": _rows(spec),
            "issuance_history_truncated": False}


def _aggregate(tmp_path: Path, monkeypatch, records: list[dict], min_bucket: int = 5) -> dict:
    monkeypatch.setattr(passive_cert, "RAW_DIR", tmp_path / "raw")
    monkeypatch.setattr(passive_cert, "AGG_DIR", tmp_path / "agg")
    hs = store.HostStore(tmp_path / "raw")
    for rec in records:
        hs.write(rec["host"], rec)
    return json.loads(passive_cert.aggregate(min_bucket=min_bucket).read_text(encoding="utf-8"))


def test_the_sector_block_gives_least_headroom_and_names_with_parallel_certificates(
        tmp_path, monkeypatch):
    records = ([_history_record(f"a{i}.example.test", "media", ACME) for i in range(3)]
               + [_history_record(f"b{i}.example.test", "media", sorted(ACME + YEARLY))
                  for i in range(2)])
    block = _aggregate(tmp_path, monkeypatch, records)["cadence"]
    media = block["sectors"]["media"]
    assert media["classes"] == {"ahead": 5, "last_minute": 0, "lapsed": 0, "no_reissuance": 0}
    assert media["median_least_headroom_days"] == 30.0
    assert media["names_with_parallel_certificates"] == 2
    assert "median_interval_days" not in media
    assert block["definition"]["method"] == "coverage"


# --- the reports -------------------------------------------------------------------

def _old_block() -> dict:
    """A cadence block as 0.18.0 and 0.19.0 wrote it."""
    return {"definition": {"window_days": 730, "dispersion_max": 0.25,
                           "classes": ["short", "near_ceiling", "irregular", "lapsed",
                                       "no_reissuance"]},
            "min_bucket_size": 5, "last_ceiling_step": ["2026-03-15"],
            "suppressed_sectors": [],
            "sectors": {"media": {"names_in_scope": 5, "names_without_history": 0,
                                  "classes": {"short": 1, "near_ceiling": 0, "irregular": 4,
                                              "lapsed": 0, "no_reissuance": 0},
                                  "median_interval_days": 3.1,
                                  "names_lapsed_since_last_step": 0}}}


def test_a_block_from_the_interval_method_is_not_printed_as_cadence():
    payload = {"generated_at": "2026-12-24T00:00:00+00:00", "modality": "A_passive_public_ct",
               "provenance": "measured", "milestone": {"date": "2030-12-31"},
               "disclosure_policy": {"min_bucket_size": 5, "suppressed_sectors": []},
               "caveat": "", "sectors": {}, "cadence": _old_block()}
    text = build_report.section_cadence(payload)
    assert "before 0.20.0" in text and "pqc-collect --aggregate-only" in text
    assert "| media |" not in text and "3.1" not in text
    page = html_report.render_html(payload, None)
    assert "before 0.20.0" in page and "3.1" not in page
