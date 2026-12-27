"""Sprint 20: cadence read from coverage, and a site read on its www name.

Two measurement faults the seed run of 2026-12-24 showed.

Cadence counted the interval between successive issuances for a name. A name
often carries several certificates at once, for different servers, from a CDN
or from a hosting provider, and their issuances interleave, so the intervals
came out at days: the sector medians ranged from 2.9 to 70.3 days, where a
client renewing 90-day certificates renews every 60. The classes read the mix
as irregular renewal. Coverage asks what an outage would: on which days was no
certificate naming the name valid, and how close to that did each renewal
come. A certificate that ends inside the coverage already given is parallel and
changes nothing.

A target list names an organisation by its domain, and many serve their site
on the www name alone. Of the 77 collected hosts with no current certificate,
38 had seen none on the bare name for more than a year, or ever. When the name
has no current certificate, the collector now asks for www.<name> and, if that
has one, reads it and says so in the record.

New names are read inside each test, so that against 0.19.0 every test fails on
its own.
"""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

import pytest

from ananke.collectors import passive_cert, runlog, sources, store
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


# --- the www name --------------------------------------------------------------------

NOW = dt.datetime.now(dt.UTC)
HOST = "h.example.test"


def _entry(cid: int, serial: str, born: float, dies: float) -> dict:
    """A crt.sh metadata row; days relative to now."""
    return {"id": cid, "serial_number": serial,
            "not_before": (NOW + dt.timedelta(days=born)).strftime(FMT),
            "not_after": (NOW + dt.timedelta(days=dies)).strftime(FMT),
            "entry_timestamp": (NOW + dt.timedelta(days=born)).strftime(FMT),
            "issuer_ca_id": 7}


def _pem() -> bytes:
    from cryptography import x509  # noqa: PLC0415
    from cryptography.hazmat.primitives import hashes, serialization  # noqa: PLC0415
    from cryptography.hazmat.primitives.asymmetric import ec  # noqa: PLC0415
    from cryptography.x509.oid import NameOID  # noqa: PLC0415
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "www." + HOST)])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(NOW - dt.timedelta(days=1))
            .not_valid_after(NOW + dt.timedelta(days=89))
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM)


class _Crt:
    """crt.sh by name: a list of entries, or an exception to raise."""

    def __init__(self, answers: dict):
        self.answers = answers
        self.searched: list[str] = []
        self.fetched: list[int] = []

    def search(self, domain, exclude_expired=True):
        self.searched.append(domain)
        answer = self.answers.get(domain, [])
        if isinstance(answer, Exception):
            raise answer
        if exclude_expired:
            return [e for e in answer if e["not_after"] > NOW.strftime(FMT)]
        return list(answer)

    def fetch_certificate(self, crtsh_id):
        self.fetched.append(crtsh_id)
        return _pem()


EXPIRED = [_entry(1, "old1", -900, -500), _entry(2, "old2", -500, -100)]
CURRENT_WWW = [_entry(3, "w1", -100, -10), _entry(4, "w2", -40, 50)]


def _collect(client, host=HOST, **kwargs) -> dict:
    return sources.CrtShSource({}, client, **kwargs)._collect_host(host, "finance")


def test_a_name_without_a_current_certificate_is_read_on_its_www_name():
    client = _Crt({HOST: EXPIRED, "www." + HOST: CURRENT_WWW})
    rec = _collect(client)
    assert client.searched == [HOST, "www." + HOST]
    assert rec["identity"] == "www." + HOST
    assert rec["names_queried"] == [HOST, "www." + HOST]
    assert rec["collection_status"] == store.COLLECTED
    assert client.fetched == [4]
    # The history is the www name's, the one whose cadence the run measures.
    assert [r["serial_number"] for r in rec["issuance_history"]] == ["w1", "w2"]


def test_a_failed_www_query_leaves_the_host_not_collected_and_counts_as_a_search():
    failure = OSError("crt.sh unreachable after 4 attempts: HTTP Error 502: Bad Gateway")
    rec = _collect(_Crt({HOST: EXPIRED, "www." + HOST: failure}))
    assert rec["collection_status"] == store.NOT_COLLECTED
    assert rec["errors"] == [f"search: www: {failure}"]
    counted = runlog.final_failures([rec])
    assert counted["by_request"] == {"search": {"http_502": 1}}
    assert counted["requests_that_exhausted_retries"] == 1


def test_a_name_with_neither_certificate_keeps_its_own_history():
    client = _Crt({HOST: EXPIRED, "www." + HOST: [_entry(9, "w0", -300, -200)]})
    rec = _collect(client)
    assert rec["identity"] == HOST
    assert rec["names_queried"] == [HOST, "www." + HOST]
    assert rec["certificates"] == [] and rec["collection_status"] == store.COLLECTED
    assert [r["serial_number"] for r in rec["issuance_history"]] == ["old1", "old2"]


@pytest.mark.parametrize(("host", "answers", "kwargs"), [
    (HOST, {HOST: CURRENT_WWW}, {}),                                   # has its own
    ("www." + HOST, {"www." + HOST: EXPIRED}, {}),                     # already www
    (HOST, {HOST: EXPIRED, "www." + HOST: CURRENT_WWW}, {"www_fallback": False}),
])
def test_the_www_name_is_asked_only_when_it_can_change_the_answer(host, answers, kwargs):
    client = _Crt(answers)
    rec = _collect(client, host=host, **kwargs)
    assert client.searched == [host]
    assert rec["identity"] == host and rec["names_queried"] == [host]


def test_the_flag_turns_the_www_query_off(tmp_path, monkeypatch):
    targets = tmp_path / "targets.yaml"
    targets.write_text("sectors:\n  finance: [h.example.test]\n", encoding="utf-8")
    seen = []
    monkeypatch.setattr(passive_cert, "collect", lambda source, ttl, force: seen.append(source))
    monkeypatch.setattr(passive_cert, "aggregate", lambda *a, **k: tmp_path / "out.json")
    assert passive_cert.main(["--targets", str(targets)]) == 0
    assert passive_cert.main(["--targets", str(targets), "--no-www-fallback"]) == 0
    assert [s.www_fallback for s in seen] == [True, False]


def _cert_record(host: str, identity: str | None) -> dict:
    from ananke.collectors.certparse import parse_certificate  # noqa: PLC0415
    rec = {"host": host, "sector": "education", "modality": "passive",
           "collected_at": AS_OF.isoformat(), "collection_status": store.COLLECTED,
           "certificates": [parse_certificate(_pem()).to_dict()], "errors": []}
    if identity is not None:
        rec["identity"] = identity
    return rec


def test_the_aggregate_and_both_reports_count_hosts_read_on_www(tmp_path, monkeypatch):
    records = ([_cert_record(f"u{i}.example.test", f"www.u{i}.example.test") for i in range(2)]
               + [_cert_record(f"v{i}.example.test", f"v{i}.example.test") for i in range(2)]
               + [_cert_record("p0.example.test", None)])           # written before 0.20.0
    payload = _aggregate(tmp_path, monkeypatch, records)
    education = payload["sectors"]["education"]
    assert education["hosts_with_certificate"] == 5
    assert education["hosts_measured_on_www"] == 2
    assert "example.test" not in json.dumps(payload)
    text = build_report.section_measured(payload)
    assert "2 hosts with a certificate were read on the www name" in text
    assert "education 2" in text
    page = html_report.render_html(payload, None)
    assert "2 of those with a certificate were read on the www name" in page
