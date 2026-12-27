"""Sprint 18: the cadence metric, crt.sh failure classes and rule-order ranges.

Three questions the 2026-08-06 run left open, each with a tool that answers it
from data a run already keeps.

How an estate replaces its certificates (T31). Since 0.17.0 the store keeps
every issuance as dates and a serial. The aggregate now counts names by cadence
class, with the interval measured against the validity ceiling in force at each
issuance, so the March 2026 cut from 398 to 200 days does not read as a change
in any estate.

Why a run failed (T24). The first run's errors were not logged. `pqc-runlog`
counts retries and final failures by class from the logs and the store, and
names no host. A connection that broke while an answer was read used to fail
its host without a retry; it is retried now.

How much rule order moves a sector (T21). First match wins, so a contested
domain lands in whichever sector comes first. The manifest now records each
sector's count at both ends of every order.

Modules are imported whole and their new names read inside each test, and the
two new modules are imported when a test first reads them, so that against
0.17.0 every test fails on its own instead of the file failing to load.

Since 0.20.0 the cadence tests below pin the classes read from coverage, the
method `tests/test_sprint20.py` explains. Each still holds the history it was
written for.
"""

from __future__ import annotations

import datetime as dt
import http.client
import importlib
import json
from pathlib import Path

import pytest
import yaml

from ananke.collectors import crtsh, passive_cert, select_targets, store
from ananke.collectors.disclosure import DisclosureViolation
from ananke.reporting import build_report, html_report


class _Module:
    """A module imported when a test first reads one of its names."""

    def __init__(self, name: str):
        self._name = name

    def __getattr__(self, attr: str):
        return getattr(importlib.import_module(self._name), attr)


cadence = _Module("ananke.scoring.cadence")
runlog = _Module("ananke.collectors.runlog")

AS_OF = dt.datetime(2026, 12, 22, tzinfo=dt.UTC)


def _day(y: int, m: int, d: int) -> dt.datetime:
    return dt.datetime(y, m, d, tzinfo=dt.UTC)


def _rows(spec: list[tuple[dt.datetime, int]]) -> list[dict]:
    """History rows as the collector stores them: crt.sh timestamps, no zone."""
    fmt = "%Y-%m-%dT%H:%M:%S"
    return [{"serial_number": f"{i:04x}", "not_before": born.strftime(fmt),
             "not_after": (born + dt.timedelta(days=life)).strftime(fmt),
             "entry_timestamp": born.strftime(fmt), "issuer_ca_id": 7}
            for i, (born, life) in enumerate(spec)]


def _every(start: dt.datetime, step: int, life: int) -> list[tuple[dt.datetime, int]]:
    out, t = [], start
    while t <= AS_OF:
        out.append((t, life))
        t += dt.timedelta(days=step)
    return out


AUTOMATED = _every(_day(2024, 6, 1), 60, 90)
MANUAL = [(_day(2024, 3, 1), 397), (_day(2025, 3, 1), 397), (_day(2026, 3, 1), 397),
          (_day(2026, 12, 1), 199)]
LAPSED = [(_day(2025, 1, 1), 397), (_day(2026, 1, 1), 200), (_day(2026, 9, 1), 200)]


# --- the cadence of one name -------------------------------------------------------

def test_an_automated_name_keeps_its_headroom_across_the_march_2026_cut():
    result = cadence.name_cadence(_rows(AUTOMATED), AS_OF)
    assert result.cadence_class == "ahead"
    # Renewed 60 days into a 90-day certificate, before the cut and after it.
    assert {round(h) for h in result.headroom_days} == {30}
    assert result.lapse_days == [] and result.parallel == 0


def test_a_yearly_renewal_a_month_ahead_is_ahead():
    result = cadence.name_cadence(_rows(MANUAL), AS_OF)
    assert result.cadence_class == "ahead"
    assert [round(h) for h in result.headroom_days] == [32, 32, 122]
    assert result.lapse_days == []


def test_a_lapse_after_the_cut_is_counted_since_the_cut():
    result = cadence.name_cadence(_rows(LAPSED), AS_OF)
    assert result.cadence_class == "lapsed"
    assert [round(d) for d in result.lapse_days] == [43]
    assert result.lapsed_since_step is True
    assert cadence.last_step_before(AS_OF.date()) == dt.date(2026, 3, 15)


def test_a_name_never_renewed_is_no_reissuance_even_after_its_certificate_ran_out():
    once = cadence.name_cadence(_rows([(_day(2026, 2, 1), 200)]), AS_OF)
    assert once.cadence_class == "no_reissuance"
    assert once.lapse_days  # it ran out in August and nothing replaced it
    assert once.lapsed_since_step is False


def test_certificates_issued_together_count_as_one_renewal():
    paired = []
    for born, life in MANUAL:
        paired += [(born, life), (born + dt.timedelta(hours=3), life)]  # RSA and ECDSA
    result = cadence.name_cadence(_rows(paired), AS_OF)
    assert [round(h) for h in result.headroom_days] == [32, 32, 122]
    assert result.parallel == 0


def test_renewals_that_leave_days_to_spare_are_last_minute():
    spec = [(_day(2025, 1, 1), 90), (_day(2025, 2, 10), 90), (_day(2025, 5, 5), 90),
            (_day(2025, 6, 1), 90), (_day(2025, 8, 25), 90), (_day(2025, 9, 20), 90),
            (_day(2025, 12, 15), 90), (_day(2026, 1, 10), 90), (_day(2026, 4, 5), 90),
            (_day(2026, 5, 1), 90), (_day(2026, 7, 25), 90), (_day(2026, 8, 20), 90),
            (_day(2026, 11, 13), 90)]
    result = cadence.name_cadence(_rows(spec), AS_OF)
    assert result.lapse_days == []
    # Every second renewal came four to six days before the coverage ran out.
    assert round(result.least_headroom) == 4 and result.late_renewals == 6
    assert result.cadence_class == "last_minute"


def test_unreadable_rows_leave_a_name_without_history():
    rows = [{"serial_number": "01", "not_before": "garbage", "not_after": None}]
    assert cadence.name_cadence(rows, AS_OF) is None


def test_a_history_cut_inside_the_window_is_flagged():
    recent = _every(_day(2026, 6, 1), 7, 30)
    assert cadence.name_cadence(_rows(recent), AS_OF, truncated=True).history_cut_inside_window
    assert not cadence.name_cadence(_rows(recent), AS_OF).history_cut_inside_window


def test_the_ceiling_schedule_follows_sc_081v3():
    assert cadence.ceiling_on(dt.date(2026, 3, 14)) == 398
    assert cadence.ceiling_on(dt.date(2026, 3, 15)) == 200
    assert cadence.ceiling_on(dt.date(2027, 3, 15)) == 100
    assert cadence.ceiling_on(dt.date(2029, 3, 15)) == 47
    assert cadence.ceiling_on(dt.date(2017, 1, 1)) is None


# --- the cadence block of the aggregate --------------------------------------------

def _record(host: str, sector: str, spec, status: str = store.COLLECTED) -> dict:
    rec = {"host": host, "sector": sector, "modality": "passive",
           "collected_at": AS_OF.isoformat(), "collection_status": status,
           "certificates": [], "errors": []}
    if spec is not None:
        rec["issuance_history"] = _rows(spec)
        rec["issuance_history_truncated"] = False
    return rec


def _aggregate(tmp_path: Path, monkeypatch, records: list[dict], min_bucket: int) -> dict:
    raw, agg = tmp_path / "raw", tmp_path / "agg"
    monkeypatch.setattr(passive_cert, "RAW_DIR", raw)
    monkeypatch.setattr(passive_cert, "AGG_DIR", agg)
    hs = store.HostStore(raw)
    for rec in records:
        hs.write(rec["host"], rec)
    return json.loads(passive_cert.aggregate(min_bucket=min_bucket).read_text(encoding="utf-8"))


def test_cadence_is_published_on_its_own_count_and_suppressed_below_it(tmp_path, monkeypatch):
    records = ([_record(f"a{i}.example.test", "media", AUTOMATED) for i in range(3)]
               + [_record(f"m{i}.example.test", "media", MANUAL) for i in range(2)]
               + [_record(f"l{i}.example.test", "legal", LAPSED) for i in range(4)])
    payload = _aggregate(tmp_path, monkeypatch, records, min_bucket=5)
    # No host has a current certificate, so the certificate counts publish nothing ...
    assert payload["sectors"] == {}
    block = payload["cadence"]
    # ... and cadence, counted on names with a history, still publishes media.
    assert list(block["sectors"]) == ["media"]
    media = block["sectors"]["media"]
    assert media["names_in_scope"] == 5
    assert media["classes"] == {"ahead": 5, "last_minute": 0, "lapsed": 0,
                                "no_reissuance": 0}
    assert block["suppressed_sectors"] == ["legal"]
    assert block["min_bucket_counts"] == "names_in_scope"
    assert block["last_ceiling_step"] == ["2026-03-15"]


def test_hosts_not_collected_are_left_out_and_hosts_without_history_are_counted(
        tmp_path, monkeypatch):
    records = ([_record(f"a{i}.example.test", "media", AUTOMATED) for i in range(5)]
               + [_record("n0.example.test", "media", AUTOMATED, status=store.NOT_COLLECTED)]
               + [_record("h0.example.test", "media", None)])
    media = _aggregate(tmp_path, monkeypatch, records, min_bucket=5)["cadence"]["sectors"]["media"]
    assert media["names_in_scope"] == 5
    assert media["names_without_history"] == 1


def test_the_cadence_block_names_no_issuance(tmp_path, monkeypatch):
    records = [_record(f"a{i}.example.test", "media", AUTOMATED) for i in range(5)]
    payload = _aggregate(tmp_path, monkeypatch, records, min_bucket=5)
    assert payload["cadence"]["sectors"]["media"]["classes"]["ahead"] == 5
    text = json.dumps(payload)
    assert "issuance_history" not in text
    assert "not_before" not in text and '"0001"' not in text
    assert "example.test" not in text


def test_a_cadence_sector_below_the_minimum_fails_the_guard(tmp_path, monkeypatch):
    def leaky(records, min_bucket, rules=None, is_collected=None):
        return {"definition": {}, "min_bucket_size": min_bucket, "suppressed_sectors": [],
                "last_ceiling_step": [], "sectors": {"media": {"names_in_scope": 1}}}
    monkeypatch.setattr(passive_cert, "sector_cadence", leaky)
    with pytest.raises(DisclosureViolation):
        _aggregate(tmp_path, monkeypatch,
                   [_record("a0.example.test", "media", AUTOMATED)], min_bucket=5)


def _payload_with_cadence() -> dict:
    return {
        "generated_at": "2026-12-22T00:00:00+00:00", "modality": "A_passive_public_ct",
        "provenance": "measured", "milestone": {"date": "2030-12-31"},
        "disclosure_policy": {"min_bucket_size": 5, "suppressed_sectors": ["media"]},
        "caveat": "", "sectors": {},
        "cadence": {"definition": cadence.CadenceRules().as_dict(), "min_bucket_size": 5,
                    "min_bucket_counts": "names_in_scope", "last_ceiling_step": ["2026-03-15"],
                    "suppressed_sectors": ["legal"],
                    "sectors": {"media": {"names_in_scope": 5, "names_without_history": 1,
                                          "classes": {"ahead": 3, "last_minute": 1,
                                                      "lapsed": 1, "no_reissuance": 0},
                                          "median_least_headroom_days": 30.0,
                                          "names_lapsed_since_last_step": 1,
                                          "names_with_parallel_certificates": 2}}},
    }


def test_the_markdown_report_prints_the_cadence_table():
    text = build_report.section_cadence(_payload_with_cadence())
    assert "| media | 5 | 3 | 1 | 1 | 0 | 30.0 | 1 | 2 |" in text
    assert "Suppressed on that count: legal." in text
    assert "predates 0.18.0" in build_report.section_cadence({"sectors": {}})


def test_the_html_report_has_a_cadence_section_only_when_one_is_published():
    page = html_report.render_html(_payload_with_cadence(), None)
    assert "How each sector replaces its certificates" in page
    plain = _payload_with_cadence()
    plain.pop("cadence")
    assert "How each sector replaces its certificates" not in html_report.render_html(plain, None)


# --- crt.sh: a broken read is retried ------------------------------------------------

class _Answer:
    def __init__(self, body: bytes):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self):
        return self.body


def test_a_connection_broken_while_reading_is_retried(monkeypatch):
    calls = []

    def urlopen(req, timeout=None):
        calls.append(timeout)
        if len(calls) == 1:
            raise http.client.IncompleteRead(b"[{")
        return _Answer(b"[]")

    monkeypatch.setattr(crtsh.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(crtsh.time, "sleep", lambda s: None)
    client = crtsh.CrtShClient(rate=crtsh.RateLimiter(min_interval=0.0, jitter=0.0), timeout=90)
    assert client.search("h.example.test") == []
    assert calls == [90, 90]


def test_the_timeout_flag_reaches_the_client(tmp_path):
    import argparse  # noqa: PLC0415
    targets = tmp_path / "targets.yaml"
    targets.write_text("sectors:\n  finance: [h.example.test]\n", encoding="utf-8")
    ns = argparse.Namespace(source="crtsh", pem_dir=None, sector=None, targets=targets,
                            rate=2.0, leaves=2, no_history=False, history_limit=500,
                            timeout=120)
    assert passive_cert._build_source(ns).client.timeout == 120
    with pytest.raises(SystemExit):
        passive_cert.main(["--targets", str(targets), "--timeout", "0", "--aggregate-only"])


# --- pqc-runlog --------------------------------------------------------------------

LOG = """\
2026-12-22 09:00:00,000 INFO    [1/3] a.example.test (finance)
2026-12-22 09:00:05,000 WARNING crt.sh retry 1/4 in 1.3s (HTTP Error 502: Bad Gateway)
2026-12-22 09:00:09,000 WARNING crt.sh retry 2/4 in 2.4s (The read operation timed out)
2026-12-22 09:00:20,000 INFO    [2/3] b.example.test (finance)
2026-12-22 09:00:25,000 WARNING crt.sh retry 1/4 in 1.1s (HTTP Error 429: Too Many Requests)
2026-12-22 09:00:28,000 WARNING crt.sh retry 2/4 in 2.2s (HTTP Error 429: Too Many Requests)
2026-12-22 09:00:33,000 WARNING crt.sh retry 3/4 in 4.5s (HTTP Error 429: Too Many Requests)
2026-12-22 09:00:41,000 WARNING crt.sh retry 4/4 in 8.2s (HTTP Error 429: Too Many Requests)
2026-12-22 09:00:50,000 INFO    [3/3] c.example.test (finance)
2026-12-22 09:00:55,000 INFO    hosts written: 3, of which not collected: 1 (a rerun asks for those again; --force re-collects the rest)
"""


def _store_records() -> list[dict]:
    return [
        {"host": "a.example.test", "collection_status": store.COLLECTED,
         "certificates": [{"x": 1}], "errors": []},
        {"host": "b.example.test", "collection_status": store.NOT_COLLECTED, "certificates": [],
         "errors": ["search: crt.sh unreachable after 4 attempts: HTTP Error 429: Too Many Requests"]},
        {"host": "c.example.test", "collection_status": store.COLLECTED,
         "certificates": [{"x": 1}],
         "errors": ["fetch 42: crt.sh unreachable after 4 attempts: <urlopen error "
                    "[Errno 54] Connection reset by peer>"]},
    ]


@pytest.mark.parametrize("text, expected", [
    ("HTTP Error 429: Too Many Requests", "rate_limited"),
    ("HTTP Error 502: Bad Gateway", "http_502"),
    ("HTTP Error 404: Not Found", "http_other"),
    ("The read operation timed out", "timeout"),
    ("<urlopen error [Errno 54] Connection reset by peer>", "connection"),
    ("IncompleteRead(2 bytes read)", "connection"),
    ("<urlopen error [Errno 8] nodename nor servname provided, or not known>", "dns"),
    ("crt.sh returned an empty body for h.example.test", "empty_answer"),
    ("crt.sh returned 120 bytes that are not JSON for h.example.test", "malformed_answer"),
    ("something new", "other"),
])
def test_every_error_the_collector_writes_has_a_class(text, expected):
    assert runlog.failure_class(text) == expected


def test_retries_belong_to_the_host_named_above_them():
    parsed = runlog.read_log(LOG)
    assert [len(r) for r in parsed["retries_by_host"].values()] == [2, 4, 0]
    assert parsed["summaries"] == [{"hosts_written": 3, "not_collected": 1}]


def test_the_summary_counts_classes_depth_and_recovery_and_names_no_host():
    summary = runlog.summarise([LOG], _store_records())
    r, s = summary["retries"], summary["store"]
    assert r["retried_requests_by_class"] == {"http_502": 1, "rate_limited": 4, "timeout": 1}
    assert r["host_passes_by_deepest_retry"] == {"2": 1, "4": 1}
    assert r["host_passes_with_a_retry"] == 2
    assert r["host_passes_with_a_retry_now_collected"] == 1
    assert r["attempts_per_request"] == 4
    assert s["hosts_not_collected"] == 1 and s["hosts_collected_with_errors"] == 1
    assert s["requests_that_exhausted_retries"] == 2
    assert s["by_request"] == {"search": {"rate_limited": 1}, "fetch": {"connection": 1}}
    assert "example.test" not in json.dumps(summary)
    assert "example.test" not in runlog.as_markdown(summary)


def test_the_runlog_command_prints_markdown_and_json(tmp_path, capsys):
    logfile = tmp_path / "collect-1.log"
    logfile.write_text(LOG, encoding="utf-8")
    raw = tmp_path / "raw"
    hs = store.HostStore(raw)
    for rec in _store_records():
        hs.write(rec["host"], rec)
    assert runlog.main([str(logfile), "--store", str(raw)]) == 0
    md = capsys.readouterr().out
    assert "| rate_limited | 4 |" in md and "pass 1: 3 hosts written, 1 not collected" in md
    assert runlog.main([str(logfile), "--store", str(raw), "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["logs_read"] == 1
    assert runlog.main([str(tmp_path / "missing.log")]) == 2


# --- rule order (T21) ---------------------------------------------------------------

RULES = {
    "finance": {"contains": ["bank"]},
    "government": {"suffix": [".gov.pl"]},
    "energy": {"contains": ["oze"]},
    "media": {"contains": ["radio", "portal"]},
}
DOMAINS = (["bank1.pl", "bank2.pl", "bank.gov.pl"]           # one contested: finance | government
           + ["a.gov.pl", "b.gov.pl", "portal.gov.pl"]       # one contested: government | media
           + ["oze1.pl", "oze2.pl", "ozeradio.pl"]           # one contested: energy | media
           + ["radio1.pl", "news-portal.pl", "x.pl"])        # x.pl matches nothing


def test_each_sector_range_spans_its_rules_last_and_first():
    ranges = select_targets.sector_count_ranges(DOMAINS, RULES)
    assert ranges == {"energy": {"min": 2, "max": 3}, "finance": {"min": 2, "max": 3},
                      "government": {"min": 2, "max": 4}, "media": {"min": 2, "max": 4}}
    assert select_targets.threshold_at_stake(ranges, 3) == ["energy", "finance", "government",
                                                            "media"]
    assert select_targets.threshold_at_stake(ranges, 5) == []


def _ranking_and_rules(tmp_path: Path) -> tuple[Path, Path]:
    ranking = tmp_path / "ranking.csv"
    ranking.write_text("".join(f"{i},{d}\n" for i, d in enumerate(DOMAINS, 1)), encoding="utf-8")
    rules = tmp_path / "rules.yaml"
    rules.write_text(yaml.safe_dump({"rules": RULES}, sort_keys=False), encoding="utf-8")
    return ranking, rules


def test_selection_writes_the_ranges_into_the_manifest(tmp_path):
    ranking, rules = _ranking_and_rules(tmp_path)
    sectors, manifest = select_targets.select(ranking, rules, ".pl", None, 3)
    cls = manifest["classification"]
    assert cls["sector_count_ranges"]["government"] == {"min": 2, "max": 4}
    # Config order puts finance first: it wins bank.gov.pl, government wins portal.gov.pl.
    assert manifest["sector_counts"] == {"finance": 3, "government": 3, "energy": 3, "media": 2}
    assert cls["threshold_at_stake"] == ["energy", "finance", "government", "media"]


def test_ranges_can_be_added_to_an_existing_manifest_from_the_target_list(tmp_path):
    ranking, rules = _ranking_and_rules(tmp_path)
    targets, manifest_path = tmp_path / "targets.yaml", tmp_path / "manifest.json"
    assert select_targets.main(["--ranking", str(ranking), "--rules", str(rules), "--min-bucket", "3",
                                "--targets-out", str(targets),
                                "--manifest-out", str(manifest_path)]) == 0
    old = json.loads(manifest_path.read_text(encoding="utf-8"))
    for key in ("sector_count_ranges", "threshold_at_stake"):
        old["classification"].pop(key)
    manifest_path.write_text(json.dumps(old), encoding="utf-8")
    assert select_targets.main(["--ranges-from", str(targets), "--rules", str(rules),
                                "--manifest-out", str(manifest_path)]) == 0
    new = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert new["classification"]["sector_count_ranges"]["media"] == {"min": 2, "max": 4}
    assert new["sector_counts"] == old["sector_counts"]
    # A different rules file, or a target list that is not this selection, changes nothing.
    other = tmp_path / "other.yaml"
    other.write_text(yaml.safe_dump({"rules": {"finance": {"contains": ["bank"]}}}), encoding="utf-8")
    assert select_targets.main(["--ranges-from", str(targets), "--rules", str(other),
                                "--manifest-out", str(manifest_path)]) == 3
    targets.write_text(yaml.safe_dump({"sectors": {"finance": ["bank1.pl"]}}), encoding="utf-8")
    assert select_targets.main(["--ranges-from", str(targets), "--rules", str(rules),
                                "--manifest-out", str(manifest_path)]) == 3
    assert json.loads(manifest_path.read_text(encoding="utf-8")) == new


def test_the_report_prints_the_range_next_to_the_count(tmp_path):
    ranking, rules = _ranking_and_rules(tmp_path)
    _sectors, manifest = select_targets.select(ranking, rules, ".pl", None, 3)
    text = build_report.section_selection(manifest)
    assert "| Sector | Selected | Across rule orders |" in text
    assert "| government | 3 | 2-4 |" in text
    assert "On the minimum depending on the order: energy, finance, government, media." in text
    manifest["classification"].pop("sector_count_ranges")
    assert "records no count range across rule orders" in build_report.section_selection(manifest)
