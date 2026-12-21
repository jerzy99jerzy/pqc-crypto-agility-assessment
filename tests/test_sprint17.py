"""Sprint 17: a failed query stops reading as a host without a certificate, and
the collector keeps each host's issuance history.

The defect class is a collection failure counted as a finding. Until 0.17.0 the
aggregate had `hosts_observed` and `hosts_with_certificate` and nothing in
between. crt.sh answers that were empty or not JSON came back from `search` as
an empty list. A host whose query failed was written to the store with a fresh
timestamp, so every rerun inside the TTL skipped it. The 2026-08-06 run left
nine of twelve education hosts in that gap, and nothing could say whether CT
holds no certificate for them or the run never finished asking (T20).

The capability is history. One query per host now returns expired entries as
well, the current certificates are picked from it locally and fetched as
before, and every issuance is kept in the host record as metadata, for the
cadence metric in docs/ROTATION-CADENCE.md (T31). The history stays in the raw
store and never reaches the aggregate.

Modules are imported whole and their new names read inside each test, so that
against 0.16.1 every test fails on its own assertion.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import logging
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from ananke.collectors import crtsh, passive_cert, sources, store
from ananke.collectors.certparse import parse_certificate
from ananke.reporting import build_report, html_report

NOW = dt.datetime.now(dt.UTC)
HOST = "h.example.test"


def _iso(days: float) -> str:
    return (NOW + dt.timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S")


def _entry(cid: int, serial: str, born: float, dies: float,
           logged: float | None = None) -> dict:
    """A crt.sh metadata row, as the JSON surface returns it."""
    return {
        "id": cid,
        "serial_number": serial,
        "not_before": _iso(born),
        "not_after": _iso(dies),
        "entry_timestamp": _iso(born if logged is None else logged),
        "issuer_ca_id": 7,
        "issuer_name": "C=US, O=Example CA, CN=Example Issuing CA",
        "common_name": HOST,
        "name_value": HOST,
    }


def _pem(cn: str = HOST, days: int = 90) -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    start = NOW - dt.timedelta(days=1)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start).not_valid_after(start + dt.timedelta(days=days))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


class Stub:
    """A crt.sh client that answers from memory and records how it was asked."""

    def __init__(self, entries=None, search_error=None, fetch_error=None, body=None):
        self.entries = entries or []
        self.search_error = search_error
        self.fetch_error = fetch_error
        self.body = body
        self.exclude_expired: list[bool] = []
        self.fetched: list[int] = []

    def search(self, domain, exclude_expired=True):
        self.exclude_expired.append(exclude_expired)
        if self.search_error:
            raise self.search_error
        return list(self.entries)

    def fetch_certificate(self, crtsh_id):
        self.fetched.append(crtsh_id)
        if self.fetch_error:
            raise self.fetch_error
        return self.body if self.body is not None else _pem()


class _Response:
    def __init__(self, body: bytes) -> None:
        self.body = body

    def read(self) -> bytes:
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> bool:
        return False


def _source(client, **kwargs):
    return sources.CrtShSource({}, client, **kwargs)


def _record(host: str, status: str | None, certs: int, errors: list[str] | None = None) -> dict:
    rec = {
        "host": host,
        "sector": "finance",
        "modality": "passive",
        "certificates": [parse_certificate(_pem(host)).to_dict() for _ in range(certs)],
        "errors": errors or [],
    }
    if status is not None:
        rec["collection_status"] = status
    return rec


def _aggregate(tmp_path: Path, monkeypatch, records: list[dict], min_bucket: int) -> dict:
    raw, agg = tmp_path / "raw", tmp_path / "agg"
    monkeypatch.setattr(passive_cert, "RAW_DIR", raw)
    monkeypatch.setattr(passive_cert, "AGG_DIR", agg)
    hs = store.HostStore(raw)
    for rec in records:
        hs.write(rec["host"], rec)
    out = passive_cert.aggregate(min_bucket=min_bucket)
    return json.loads(out.read_text(encoding="utf-8"))


# --- a failed query is not a finding ---------------------------------------------

def test_a_failed_search_marks_the_host_not_collected():
    rec = _source(Stub(search_error=RuntimeError("crt.sh unreachable after 4 attempts"))
                  )._collect_host(HOST, "finance")
    assert rec["collection_status"] == store.NOT_COLLECTED
    assert rec["certificates"] == []
    assert rec["errors"] and rec["errors"][0].startswith("search:")


def test_an_answer_that_is_not_json_marks_the_host_not_collected(monkeypatch):
    monkeypatch.setattr(crtsh.urllib.request, "urlopen",
                        lambda req, timeout=None: _Response(b"<html>502 Bad Gateway</html>"))
    client = crtsh.CrtShClient(rate=crtsh.RateLimiter(min_interval=0.0, jitter=0.0))
    rec = _source(client)._collect_host(HOST, "finance")
    assert rec["collection_status"] == store.NOT_COLLECTED
    assert "not JSON" in rec["errors"][0]


def test_an_empty_answer_is_a_host_without_a_certificate():
    rec = _source(Stub(entries=[]))._collect_host(HOST, "finance")
    assert rec["collection_status"] == store.COLLECTED
    assert rec["certificates"] == []
    assert rec["errors"] == []


def test_named_certificates_that_cannot_be_read_mark_the_host_not_collected():
    current = [_entry(1, "aa", -10, 80)]
    failed = _source(Stub(entries=current, fetch_error=RuntimeError("504")))._collect_host(
        HOST, "finance")
    assert failed["collection_status"] == store.NOT_COLLECTED
    unreadable = _source(Stub(entries=current, body=b"<html>busy</html>"))._collect_host(
        HOST, "finance")
    assert unreadable["certificates"] and unreadable["certificates"][0].get("parse_error")
    assert unreadable["collection_status"] == store.NOT_COLLECTED


def test_a_partial_run_keeps_the_three_counts_apart(tmp_path, monkeypatch):
    records = (
        [_record(f"w{i}.example.test", store.COLLECTED, 1) for i in range(5)]
        + [_record(f"n{i}.example.test", store.NOT_COLLECTED, 0, ["search: 504"]) for i in range(2)]
        + [_record("e0.example.test", store.COLLECTED, 0)]
    )
    sector = _aggregate(tmp_path, monkeypatch, records, min_bucket=5)["sectors"]["finance"]
    assert sector["hosts_observed"] == 8
    assert sector["hosts_with_certificate"] == 5
    assert sector["hosts_without_certificate"] == 1
    assert sector["hosts_not_collected"] == 2
    assert sector["hosts_observed"] == (sector["hosts_with_certificate"]
                                        + sector["hosts_without_certificate"]
                                        + sector["hosts_not_collected"])
    # The minimum still counts the hosts the labels describe, and nothing else.
    payload = _aggregate(tmp_path, monkeypatch, records, min_bucket=6)
    assert payload["sectors"] == {}
    assert payload["disclosure_policy"]["suppressed_sectors"] == ["finance"]


def test_records_written_before_0_17_are_classified_by_their_errors(tmp_path, monkeypatch):
    records = (
        [_record(f"w{i}.example.test", None, 1) for i in range(5)]
        + [_record("old-failed.example.test", None, 0, ["search: timed out"])]
        + [_record("old-empty.example.test", None, 0)]
    )
    sector = _aggregate(tmp_path, monkeypatch, records, min_bucket=5)["sectors"]["finance"]
    assert sector["hosts_not_collected"] == 1
    assert sector["hosts_without_certificate"] == 1
    assert store.collection_status(records[5]) == store.NOT_COLLECTED
    assert store.collection_status(records[6]) == store.COLLECTED


def test_a_host_the_last_run_did_not_collect_is_never_fresh(tmp_path):
    hs = store.HostStore(tmp_path, ttl_seconds=3600)
    hs.write("failed.example.test", _record("failed.example.test", store.NOT_COLLECTED, 0,
                                            ["search: 502"]))
    hs.write("done.example.test", _record("done.example.test", store.COLLECTED, 1))
    assert hs.is_fresh("failed.example.test") is False
    assert hs.is_fresh("done.example.test") is True


def test_the_collector_logs_how_many_hosts_were_not_collected(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(passive_cert, "RAW_DIR", tmp_path / "raw")

    class Source:
        skip = None

        def iter_records(self):
            yield _record("a.example.test", store.COLLECTED, 1)
            yield _record("b.example.test", store.NOT_COLLECTED, 0, ["search: 504"])

    with caplog.at_level(logging.INFO, logger="passive_cert"):
        assert passive_cert.collect(Source(), ttl=3600, force=False) == 2
    assert "not collected: 1" in caplog.text


def test_a_supplied_file_without_a_readable_certificate_is_not_collected(tmp_path):
    (tmp_path / "good.pem").write_bytes(_pem("good.example.test"))
    (tmp_path / "broken.pem").write_bytes(b"-----BEGIN CERTIFICATE-----\nnot base64\n")
    records = {r["host"]: r for r in sources.LocalPemSource(tmp_path, "logistics").iter_records()}
    assert records["good.example.test"]["collection_status"] == store.COLLECTED
    broken = [r for h, r in records.items() if h != "good.example.test"]
    assert len(broken) == 1
    assert broken[0]["collection_status"] == store.NOT_COLLECTED
    assert broken[0]["errors"]


# --- issuance history -----------------------------------------------------------

def test_history_keeps_every_issuance_once_and_fetches_only_current_certificates():
    entries = [
        _entry(11, "s1", -400, -10, logged=-399),   # expired, the certificate
        _entry(10, "s1", -400, -10, logged=-400),   # expired, its precertificate
        _entry(20, "s2", -100, 100),
        _entry(30, "s3", -10, 190),
    ]
    stub = Stub(entries=entries)
    rec = _source(stub, leaves=2)._collect_host(HOST, "finance")
    assert stub.exclude_expired == [False]
    rows = rec["issuance_history"]
    assert [r["serial_number"] for r in rows] == ["s1", "s2", "s3"]
    assert rows[0]["entry_timestamp"] == _iso(-400)
    assert all(set(r) == set(crtsh.HISTORY_FIELDS) for r in rows)
    assert rec["issuance_history_truncated"] is False
    # The expired issuance is history, never the current posture.
    assert sorted(stub.fetched) == [20, 30]
    assert rec["collection_status"] == store.COLLECTED


def test_a_host_whose_certificates_have_all_expired_has_history_and_no_certificate():
    stub = Stub(entries=[_entry(1, "old", -500, -100)])
    rec = _source(stub)._collect_host(HOST, "finance")
    assert stub.fetched == []
    assert rec["certificates"] == []
    assert [r["serial_number"] for r in rec["issuance_history"]] == ["old"]
    assert rec["collection_status"] == store.COLLECTED


def test_history_keeps_the_most_recent_issuances_when_cut():
    entries = [_entry(i, f"s{i}", -90 * (6 - i), -90 * (6 - i) + 90) for i in range(1, 6)]
    rows, truncated = crtsh.issuance_history(entries, limit=3)
    assert truncated is True
    assert [r["serial_number"] for r in rows] == ["s3", "s4", "s5"]


def test_without_history_the_query_excludes_expired_entries_and_keeps_none():
    stub = Stub(entries=[_entry(1, "aa", -10, 80)])
    rec = _source(stub, history=False)._collect_host(HOST, "finance")
    assert stub.exclude_expired == [True]
    assert "issuance_history" not in rec
    assert rec["collection_status"] == store.COLLECTED


def test_issuance_history_never_reaches_the_aggregate(tmp_path, monkeypatch):
    records = []
    for i in range(5):
        rec = _record(f"w{i}.example.test", store.COLLECTED, 1)
        rec["issuance_history"] = [{"serial_number": f"0badc0ffee{i:02d}",
                                    "not_before": _iso(-90), "not_after": _iso(0),
                                    "entry_timestamp": _iso(-90), "issuer_ca_id": 7}]
        records.append(rec)
    text = json.dumps(_aggregate(tmp_path, monkeypatch, records, min_bucket=5))
    assert "issuance_history" not in text
    assert "0badc0ffee" not in text


def test_the_history_flags_reach_the_source(tmp_path):
    targets = tmp_path / "targets.yaml"
    targets.write_text("sectors:\n  finance:\n    - a.example.test\n", encoding="utf-8")
    args = argparse.Namespace(source="crtsh", pem_dir=None, sector=None, targets=targets,
                              rate=0.0, leaves=2, no_history=True, history_limit=7,
                              timeout=45)
    src = passive_cert._build_source(args)
    assert src.history is False
    assert src.history_limit == 7
    with pytest.raises(SystemExit):
        passive_cert.main(["--aggregate-only", "--history-limit", "0"])


# --- the reports say where every host went --------------------------------------

def _sectors_payload(**extra) -> dict:
    sector = {
        "hosts_observed": 8, "hosts_with_certificate": 5,
        "quantum_vulnerable_key": {"True": 5}, "valid_beyond_milestone": {"False": 5},
        "pqc_indicators_observed": 0, "key_algorithms": {"RSA-2048": 5},
        "self_resolving_via_rotation": 5, "intervention_required": 0,
        "rotation_bands": {"<=100d": 5}, "rotation_stats": None,
        "intervention_expiry_years": {},
    }
    sector.update(extra)
    return {
        "generated_at": "2026-12-20T00:00:00+00:00", "modality": "A_passive_public_ct",
        "provenance": "measured", "milestone": {"date": "2030-12-31"},
        "disclosure_policy": {"min_bucket_size": 5, "suppressed_sectors": []},
        "caveat": "", "sectors": {"finance": sector},
    }


def test_the_markdown_report_has_a_column_for_each_outcome():
    text = build_report.section_measured(
        _sectors_payload(hosts_without_certificate=1, hosts_not_collected=2))
    assert "| Without cert | Not collected |" in text
    assert "| finance | 8 | 5 | 1 | 2 |" in text
    older = build_report.section_measured(_sectors_payload())
    assert "| finance | 8 | 5 | not recorded | not recorded |" in older


def test_the_html_report_says_where_every_host_went():
    page = html_report.render_html(
        _sectors_payload(hosts_without_certificate=1, hosts_not_collected=2), None)
    assert ("8 hosts observed: 5 with a readable certificate, 1 without a current "
            "certificate, 2 not collected.") in page
    assert "hosts observed:" not in html_report.render_html(_sectors_payload(), None)
