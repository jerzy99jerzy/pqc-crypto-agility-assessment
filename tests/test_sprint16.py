"""Sprint 16: the committed aggregates, exported to Splunk.

The export adds a network peer, the operator's own HTTP Event Collector, and a
credential, its token. The tests hold five promises:

1. What leaves is what is already committed. Events come from
   `data/aggregates/` only, every envelope passes the structural guard on its
   own, and one failure stops the export whole.
2. The contract is fixed. Each sourcetype carries a pinned set of fields, the
   tri-states are emitted whole with their unknown count, and a change to the
   set fails here before it breaks a search.
3. The transport refuses rather than degrades: https or loopback http behind a
   flag, verification always on with a CA bundle as the only way to trust a
   private CA, redirects refused, the token in a header and in no message.
4. A file written for review is held to the same rules when it is sent.
5. What the documents say matches: the contract table in docs/SPLUNK.md
   against the events, and the README's Stage 7 blocks run as pasted.

The transport tests run a real TLS server on loopback, with a CA and a server
certificate generated at test time, so trust is exercised by the ssl module and
not by a mock.

0.16.1 adds the rule that replaced the bracketed provenance labels in the
documents, the SPL and KQL headers and the report: no label anywhere in the
tree, the SPL validation status as a sentence about a live indexer, and the
README's list of provenance values held to the values the code emits.
"""

from __future__ import annotations

import csv
import datetime as dt
import ipaddress
import json
import logging
import os
import re
import shutil
import ssl
import subprocess
import sys
import threading
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import ananke.scoring.hndl_score as hs
from ananke.collectors import crosscheck, keys, passive_cert
from ananke.collectors.disclosure import DisclosureViolation
from ananke.collectors.store import HostStore, write_json_atomic
from ananke.inventory.pqc_capability import analyse
from ananke.inventory.pqc_capability import load_config as capability_config
from ananke.reporting import splunk_export as sx

REPO = Path(__file__).resolve().parents[1]
TOKEN = "11111111-2222-3333-4444-555555555555"


# --------------------------------------------------------------------------- #
# A full set of aggregates, written by the real writers
# --------------------------------------------------------------------------- #
def _cert(vulnerable, not_after: str, days: int) -> dict:
    return {"key_algorithm": "RSA" if vulnerable else "ML-DSA", "key_parameter": 2048,
            "key_quantum_vulnerable": vulnerable,
            "signature_algorithm": "sha256WithRSAEncryption",
            "signature_quantum_vulnerable": vulnerable,
            "valid_beyond_milestone": not_after > "2031", "validity_days": days,
            "not_after": not_after, "issuer_o": "Example Trust Services"}


@pytest.fixture
def aggregates(tmp_path, monkeypatch) -> Path:
    raw, agg = tmp_path / "raw", tmp_path / "agg"
    raw.mkdir()
    agg.mkdir()
    for module in (passive_cert, hs):
        monkeypatch.setattr(module, "RAW_DIR", raw)
        monkeypatch.setattr(module, "AGG_DIR", agg)

    store = HostStore(raw)
    estate = [(True, "2027-03-01T00:00:00+00:00", 90),
              (True, "2027-04-01T00:00:00+00:00", 90),
              (True, "2033-01-01T00:00:00+00:00", 1460),
              (None, "2028-01-01T00:00:00+00:00", 398),
              (False, "2029-06-01T00:00:00+00:00", 365),
              (True, "2026-12-31T00:00:00+00:00", 47)]
    for i, (vulnerable, not_after, days) in enumerate(estate):
        host = f"h{i}.operator.example"
        store.write(host, {"host": host, "sector": "logistics",
                           "modality": "first_party_offline",
                           "certificates": [_cert(vulnerable, not_after, days)]})
    passive_cert.aggregate()
    write_json_atomic(agg / "hndl_sector_scores.json", hs.score_from_store(hs.load_config()))

    shutil.copy(REPO / "data" / "aggregates" / "selection_manifest.json", agg)

    kms = tmp_path / "kms.json"
    kms.write_text(json.dumps([
        {"kty": "RSA", "key_ops": ["wrapKey", "unwrapKey"]},
        {"kty": "EC", "key_ops": ["sign", "verify"], "expires": "2032-01-01T00:00:00+00:00"},
        {"kty": "SOMETHING-NEW"},
    ]), encoding="utf-8")
    keys.run(kms, "logistics", agg / "key_inventory.json")

    reported, public = tmp_path / "reported", tmp_path / "public"
    for name in ("a.operator.example", "b.operator.example"):
        HostStore(reported).write(name, {"host": name, "certificates": []})
    for name in ("b.operator.example", "c.operator.example"):
        HostStore(public).write(name, {"host": name, "certificates": []})
    crosscheck.run(reported, public, agg / "estate_completeness.json")

    inventory = tmp_path / "software.csv"
    with open(inventory, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["DeviceId", "SoftwareVendor",
                                                "SoftwareName", "SoftwareVersion"])
        writer.writeheader()
        writer.writerows([
            {"DeviceId": "d1", "SoftwareVendor": "openssl", "SoftwareName": "openssl",
             "SoftwareVersion": "3.5.0"},
            {"DeviceId": "d2", "SoftwareVendor": "openssl", "SoftwareName": "openssl",
             "SoftwareVersion": "3.0.13"},
        ])
    write_json_atomic(agg / "pqc_capability.json", analyse(inventory, capability_config()))

    (agg / "handshake_demo.json").write_text(json.dumps({
        "generated_at": "2026-11-29T00:00:00+00:00",
        "results": [{"host": "cloudflare.com", "negotiated_group": "X25519MLKEM768"}],
    }), encoding="utf-8")
    (agg / "notes.json").write_text("{}", encoding="utf-8")
    return agg


def _by_type(envelopes: list[dict]) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for env in envelopes:
        out.setdefault(env["sourcetype"], []).append(env)
    return out


# --------------------------------------------------------------------------- #
# 1. what leaves is what is already committed
# --------------------------------------------------------------------------- #
def test_every_mapped_artefact_becomes_events_and_the_run_event_comes_last(aggregates):
    envelopes = sx.build_events(aggregates)
    by_type = _by_type(envelopes)
    assert {st: len(v) for st, v in by_type.items()} == {
        "ananke:selection": 1, "ananke:sector": 1, "ananke:score": 1,
        "ananke:keys": 1, "ananke:crosscheck": 1, "ananke:capability": 2,
        "ananke:run": 1}
    run = envelopes[-1]["event"]
    assert envelopes[-1]["sourcetype"] == "ananke:run"
    assert run["event_count"] == len(envelopes) - 1
    assert {a["artifact"] for a in run["artifacts"]} == set(sx._BUILDERS)
    skipped = {s["artifact"]: s["reason"] for s in run["skipped"]}
    assert "T1" in skipped["handshake_demo.json"]
    assert skipped["notes.json"] == "not an artefact this exporter maps"


def test_the_handshake_record_never_reaches_an_event(aggregates):
    body = sx.batch_body(sx.build_events(aggregates)).decode()
    assert "cloudflare.com" not in body
    assert "operator.example" not in body, "no host from any store or export"


def test_the_exporter_reads_the_aggregates_and_never_the_raw_store(aggregates, monkeypatch):
    """Delete the store after aggregation: the export must not notice."""
    shutil.rmtree(passive_cert.RAW_DIR)
    assert len(sx.build_events(aggregates)) == 8


def test_no_envelope_carries_a_host_field(aggregates):
    assert all("host" not in env for env in sx.build_events(aggregates))


def _poison_modality(doc):
    doc["modality"] = "acme-bank.pl"


def _poison_nested(doc):
    doc["sectors"]["logistics"]["rotation_stats"]["median"] = "see 192.0.2.10"


def _poison_fingerprint(doc):
    doc["disclosure_policy"]["threshold_source"] = "ab" * 32


@pytest.mark.parametrize("poison", [_poison_modality, _poison_nested, _poison_fingerprint])
def test_one_poisoned_value_stops_the_whole_export(aggregates, tmp_path, poison):
    """A hostname, an IPv4 literal and a fingerprint, each in a field the
    exporter carries. A value in a field it does not carry never leaves, which
    is the other half of the same property."""
    path = aggregates / "sectors.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    poison(doc)
    path.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(DisclosureViolation):
        sx.build_events(aggregates)
    out = tmp_path / "batch.json"
    assert sx.main(["--out", str(out), "--aggregates", str(aggregates)]) == 3
    assert not out.exists(), "nothing is written when one event fails"


def test_an_unreadable_artefact_is_a_configuration_error(aggregates):
    (aggregates / "sectors.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(sx.ConfigError):
        sx.build_events(aggregates)


# --------------------------------------------------------------------------- #
# 2. the contract
# --------------------------------------------------------------------------- #
_COMMON = ["ananke_version", "artifact", "artifact_generated_at", "export_id",
           "provenance", "schema"]
CONTRACT = {
    "ananke:sector": _COMMON + [
        "beyond_milestone_false", "beyond_milestone_true", "beyond_milestone_unknown",
        "hosts_observed", "hosts_with_certificate", "intervention_expiry_years",
        "intervention_required", "issuers", "key_algorithms", "key_vulnerable_false",
        "key_vulnerable_true", "key_vulnerable_unknown", "milestone", "min_bucket_size",
        "modality", "pqc_indicators_observed", "rotation_bands", "rotation_stats",
        "sector", "self_resolving_via_rotation", "signature_algorithms",
        "threshold_source", "validity_days_buckets"],
    "ananke:score": _COMMON + [
        "band_distribution", "confidentiality_horizon_years",
        "exposure_years_beyond_milestone", "horizon_provenance", "min_bucket_size",
        "model_version", "n", "score_max", "score_mean", "score_min", "sector",
        "threshold_source"],
    "ananke:keys": _COMMON + [
        "expires_before_milestone", "hsm_backed", "key_families", "keys_observed",
        "milestone", "modality", "no_expiry_set", "outlives_milestone", "purposes",
        "quantum_vulnerable_false", "quantum_vulnerable_true",
        "quantum_vulnerable_unknown", "rotation_policy_absent",
        "rotation_policy_present", "rotation_policy_unknown", "sector",
        "vulnerable_by_purpose"],
    "ananke:crosscheck": _COMMON + [
        "check", "in_both", "public_coverage_of_reported_set", "publicly_logged_hosts",
        "publicly_logged_not_in_reported_set", "reported_hosts",
        "reported_not_publicly_logged"],
    "ananke:capability": _COMMON + [
        "devices", "distinct_devices_in_export", "interpretation_provenance",
        "inventory_file", "library", "reason", "rows", "rows_in_export", "threshold",
        "threshold_provenance", "verdict", "version"],
    "ananke:selection": _COMMON + [
        "ambiguous_domains", "bias_provenance", "filters", "known_bias",
        "min_bucket_size", "ranking_file", "ranking_sha256_prefix", "rows_in_scope",
        "rule_collisions", "rules_file", "rules_sha256_prefix", "sector_counts",
        "unclassified", "undersized_sectors"],
    "ananke:run": ["ananke_version", "artifacts", "disclosure", "event_count",
                   "export_id", "exported_at", "milestone", "modality", "provenance",
                   "schema", "skipped"],
}


def test_each_sourcetype_carries_exactly_the_contract_fields(aggregates):
    """The consumed-artefact check of ENGINEERING.md section 2. A field added,
    renamed or dropped fails here; the answer is to update docs/SPLUNK.md and
    decide whether the change is additive or a new schema suffix."""
    for sourcetype, envelopes in _by_type(sx.build_events(aggregates)).items():
        for env in envelopes:
            assert sorted(env["event"]) == sorted(CONTRACT[sourcetype]), sourcetype
            assert env["event"]["schema"] == "ananke-splunk/1"


def test_the_tri_states_are_emitted_whole_with_their_unknown_count(aggregates):
    sector = _by_type(sx.build_events(aggregates))["ananke:sector"][0]["event"]
    assert (sector["key_vulnerable_true"], sector["key_vulnerable_false"],
            sector["key_vulnerable_unknown"]) == (4, 1, 1)
    assert sector["beyond_milestone_true"] == 1
    assert sector["beyond_milestone_false"] == 5
    assert sector["beyond_milestone_unknown"] == 0, "zero is emitted, not omitted"
    keys_event = _by_type(sx.build_events(aggregates))["ananke:keys"][0]["event"]
    assert keys_event["quantum_vulnerable_unknown"] == 1


def test_an_unrecognised_counter_key_lands_in_unknown():
    assert sx._tristate({"True": 2, "None": 1, "something-new": 1}) == (2, 0, 2)


def test_event_time_is_the_artefact_time_and_the_run_time_is_the_export(aggregates):
    now = dt.datetime(2026, 11, 29, 1, 2, 3, tzinfo=dt.UTC)
    envelopes = sx.build_events(aggregates, now=now)
    sectors = json.loads((aggregates / "sectors.json").read_text(encoding="utf-8"))
    sector_env = _by_type(envelopes)["ananke:sector"][0]
    assert sector_env["time"] == sx._epoch(sectors["generated_at"])
    assert envelopes[-1]["time"] == now.timestamp()


def test_provenance_labels_follow_the_artefact(aggregates):
    by_type = _by_type(sx.build_events(aggregates))
    assert by_type["ananke:sector"][0]["event"]["provenance"] == "reported"
    score = by_type["ananke:score"][0]["event"]
    assert (score["provenance"], score["horizon_provenance"]) == ("inference", "assumption")
    assert by_type["ananke:keys"][0]["event"]["provenance"] == "reported"


def test_an_index_is_set_on_every_envelope_or_on_none(aggregates):
    assert all("index" not in e for e in sx.build_events(aggregates))
    assert all(e["index"] == "lab_pqc" for e in sx.build_events(aggregates, index="lab_pqc"))
    for bad in ("Lab_PQC", "_internal", "-x", "a b"):
        with pytest.raises(sx.ConfigError):
            sx.build_events(aggregates, index=bad)


# --------------------------------------------------------------------------- #
# 4. the file, written and sent back
# --------------------------------------------------------------------------- #
def test_out_writes_the_exact_batch_and_reads_back(aggregates, tmp_path):
    out = tmp_path / "exports" / "batch.json"
    assert sx.main(["--out", str(out), "--aggregates", str(aggregates)]) == 0
    lines = out.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 8 and all(json.loads(line)["event"]["schema"] for line in lines)
    assert len(sx.read_batch(out)) == 8


def test_an_edited_file_is_refused_before_anything_is_sent(aggregates, tmp_path):
    out = tmp_path / "batch.json"
    sx.write_batch(sx.build_events(aggregates), out)
    lines = out.read_text(encoding="utf-8").splitlines()
    env = json.loads(lines[1])
    env["event"]["note"] = "ask acme-bank.pl"
    lines[1] = json.dumps(env)
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(DisclosureViolation):
        sx.read_batch(out)


@pytest.mark.parametrize("line", [
    "not json",
    json.dumps({"event": {"schema": "ananke-splunk/1"}, "sourcetype": "syslog"}),
    json.dumps({"event": {"schema": "other/1"}, "sourcetype": "ananke:run"}),
    json.dumps({"event": {"schema": "ananke-splunk/1"}, "sourcetype": "ananke:run",
                "index": "Not An Index"}),
])
def test_a_line_that_is_not_an_ananke_envelope_refuses_the_file(tmp_path, line):
    path = tmp_path / "batch.json"
    path.write_text(line + "\n", encoding="utf-8")
    with pytest.raises(sx.ConfigError):
        sx.read_batch(path)


# --------------------------------------------------------------------------- #
# 3. configuration: refusals before any request
# --------------------------------------------------------------------------- #
def test_the_url_must_be_https_or_loopback_http_behind_its_flag():
    assert sx.parse_url("https://splunk.example.internal:8088")[0] == \
        "https://splunk.example.internal:8088/services/collector/event"
    with pytest.raises(sx.ConfigError):
        sx.parse_url("http://splunk.example.internal:8088")
    with pytest.raises(sx.ConfigError):
        sx.parse_url("http://splunk.example.internal:8088", allow_http_loopback=True)
    with pytest.raises(sx.ConfigError):
        sx.parse_url("http://127.0.0.1:8088")
    assert sx.parse_url("http://127.0.0.1:8088", allow_http_loopback=True)[1] == \
        "http://127.0.0.1:8088/services/collector/health"


@pytest.mark.parametrize("url", [
    "https://user:pw@splunk.example.internal:8088/services/collector/event",
    "https://splunk.example.internal:8088/services/collector/event?token=abc",
    "https://splunk.example.internal:8088/services/collector/event#x",
    "https://splunk.example.internal:8088/services/collector/raw",
    "https://splunk.example.internal:99999/services/collector/event",
    "https://splunk.example.internal:8088/services/collector/event ",
    "ftp://splunk.example.internal/",
    "",
])
def test_a_url_that_would_leak_or_misroute_is_refused(url):
    with pytest.raises(sx.ConfigError):
        sx.parse_url(url)


def _env(**extra) -> dict[str, str]:
    return {"ANANKE_HEC_URL": "https://splunk.example.internal:8088", **extra}


def test_a_token_with_whitespace_is_refused_not_trimmed(caplog):
    with pytest.raises(sx.ConfigError) as exc:
        sx.config_from_env(_env(ANANKE_HEC_TOKEN=TOKEN + "\n"))
    assert TOKEN not in str(exc.value)
    assert "37 characters" in str(exc.value), "the length is the only diagnostic"


def test_a_token_file_must_be_0600_and_may_end_with_one_newline(tmp_path):
    path = tmp_path / "hec.token"
    path.write_text(TOKEN + "\n", encoding="utf-8")
    os.chmod(path, 0o600)
    assert sx.config_from_env(_env(ANANKE_HEC_TOKEN_FILE=str(path))).token == TOKEN
    path.write_text(TOKEN + "\n\n", encoding="utf-8")
    with pytest.raises(sx.ConfigError):
        sx.config_from_env(_env(ANANKE_HEC_TOKEN_FILE=str(path)))
    path.write_text(TOKEN + "\n", encoding="utf-8")
    os.chmod(path, 0o644)
    with pytest.raises(sx.ConfigError, match="chmod 600"):
        sx.config_from_env(_env(ANANKE_HEC_TOKEN_FILE=str(path)))
    with pytest.raises(sx.ConfigError):
        sx.config_from_env(_env(ANANKE_HEC_TOKEN_FILE=str(tmp_path)))


def test_one_token_source_only_and_none_is_refused_for_sending(tmp_path):
    path = tmp_path / "hec.token"
    path.write_text(TOKEN, encoding="utf-8")
    os.chmod(path, 0o600)
    with pytest.raises(sx.ConfigError, match="not both"):
        sx.config_from_env(_env(ANANKE_HEC_TOKEN=TOKEN, ANANKE_HEC_TOKEN_FILE=str(path)))
    with pytest.raises(sx.ConfigError, match="no token"):
        sx.config_from_env(_env())
    assert sx.config_from_env(_env(), require_token=False).token is None


def test_a_ca_bundle_must_be_a_usable_certificate_file(tmp_path):
    with pytest.raises(sx.ConfigError):
        sx.config_from_env(_env(ANANKE_HEC_CA_BUNDLE=str(tmp_path / "absent.pem")),
                           require_token=False)
    junk = tmp_path / "junk.pem"
    junk.write_text("not a certificate", encoding="utf-8")
    with pytest.raises(sx.ConfigError):
        sx.config_from_env(_env(ANANKE_HEC_CA_BUNDLE=str(junk)), require_token=False)


def test_there_is_no_switch_that_turns_verification_off():
    """The property is an absence, so it is checked as one: no variable the
    module reads names verification, and no unverified context is built."""
    source = Path(sx.__file__).read_text(encoding="utf-8")
    assert "_create_unverified_context" not in source
    assert "CERT_NONE" not in source
    assert "check_hostname = False" not in source
    assert sorted(set(__import__("re").findall(r'"(ANANKE_HEC_[A-Z_]+)"', source))) == [
        "ANANKE_HEC_ALLOW_HTTP_LOOPBACK", "ANANKE_HEC_CA_BUNDLE", "ANANKE_HEC_INDEX",
        "ANANKE_HEC_TOKEN", "ANANKE_HEC_TOKEN_FILE", "ANANKE_HEC_URL"]


# --------------------------------------------------------------------------- #
# 3. transport, against a real TLS server on loopback
# --------------------------------------------------------------------------- #
def _ca_and_server(tmp_path: Path) -> tuple[Path, Path, Path]:
    """A CA and a server certificate the way strict X.509 wants them: keyUsage
    on the CA, an authority key identifier on the leaf."""
    now = dt.datetime.now(dt.UTC) - dt.timedelta(minutes=5)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-hec-ca")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now).not_valid_after(now + dt.timedelta(days=1))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False,
                                       key_encipherment=False, data_encipherment=False,
                                       key_agreement=False, key_cert_sign=True,
                                       crl_sign=True, encipher_only=False,
                                       decipher_only=False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
                         critical=False)
          .sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-hec")]))
            .issuer_name(ca_name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                           critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    ca_pem, cert_pem, key_pem = (tmp_path / n for n in ("ca.pem", "hec.pem", "hec.key"))
    ca_pem.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    cert_pem.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    key_pem.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                          serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    return ca_pem, cert_pem, key_pem


class _Hec:
    """A loopback HTTPS server that records requests and answers by script."""

    def __init__(self, tmp_path: Path):
        self.ca, cert, key = _ca_and_server(tmp_path)
        self.requests: list[dict] = []
        self.statuses: list[int] = []      # consumed per POST; default 200
        self.redirect = False
        hec = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _answer(self, status: int, body: dict, headers=()):
                payload = json.dumps(body).encode()
                self.send_response(status)
                for k, v in headers:
                    self.send_header(k, v)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self):
                hec.requests.append({"method": "GET", "path": self.path,
                                     "headers": dict(self.headers)})
                self._answer(200, {"text": "HEC is healthy", "code": 17})

            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                hec.requests.append({"method": "POST", "path": self.path,
                                     "headers": dict(self.headers),
                                     "body": self.rfile.read(length)})
                if hec.redirect:
                    self._answer(307, {}, [("Location", "/services/collector/event2")])
                    return
                status = hec.statuses.pop(0) if hec.statuses else 200
                self._answer(status, {"text": "Success" if status == 200 else "no",
                                      "code": 0 if status == 200 else 4})

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.url = f"https://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def hec(tmp_path, monkeypatch):
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.setenv(name, "127.0.0.1,localhost")
    server = _Hec(tmp_path)
    yield server
    server.close()


def _cfg(hec: _Hec, ca: bool = True) -> sx.HecConfig:
    env = {"ANANKE_HEC_URL": hec.url, "ANANKE_HEC_TOKEN": TOKEN}
    if ca:
        env["ANANKE_HEC_CA_BUNDLE"] = str(hec.ca)
    return sx.config_from_env(env)


def test_send_delivers_over_tls_trusted_through_the_ca_bundle(hec, aggregates):
    envelopes = sx.build_events(aggregates)
    assert sx.send(envelopes, _cfg(hec)) == len(envelopes)
    (request,) = hec.requests
    assert (request["method"], request["path"]) == ("POST", "/services/collector/event")
    assert request["headers"]["Authorization"] == f"Splunk {TOKEN}"
    received = [json.loads(line) for line in request["body"].decode().splitlines()]
    assert [e["sourcetype"] for e in received] == [e["sourcetype"] for e in envelopes]


def test_without_the_ca_bundle_the_receiver_is_not_trusted(hec, aggregates):
    """Negative control for the test above: the same server, the system trust
    store, and the handshake fails before a byte of HTTP is sent."""
    with pytest.raises(sx.DeliveryError, match="ANANKE_HEC_CA_BUNDLE"):
        sx.send(sx.build_events(aggregates), _cfg(hec, ca=False))
    assert hec.requests == []


def test_a_redirect_is_refused_not_followed(hec, aggregates):
    hec.redirect = True
    with pytest.raises(sx.DeliveryError, match="redirect"):
        sx.send(sx.build_events(aggregates), _cfg(hec))
    assert len(hec.requests) == 1, "the body and the token went nowhere else"


@pytest.mark.parametrize(("status", "hint"), [
    (403, "the token is invalid or disabled"),
    # HEC's table also answers an invalid or disabled token with 400 (codes 21
    # and 22), so the 400 hint cannot point at the index alone.
    (400, "or an invalid or disabled token"),
    (500, "internal error"),
])
def test_a_refused_batch_names_the_status_and_never_the_token(hec, aggregates, caplog,
                                                              status, hint):
    hec.statuses = [status]
    with caplog.at_level(logging.DEBUG):
        with pytest.raises(sx.DeliveryError) as exc:
            sx.send(sx.build_events(aggregates), _cfg(hec))
    assert f"HTTP {status}" in str(exc.value) and hint in str(exc.value)
    assert TOKEN not in str(exc.value) and TOKEN not in caplog.text


def test_batches_split_and_a_partial_delivery_is_reported(hec, aggregates, monkeypatch):
    monkeypatch.setattr(sx, "MAX_BATCH_EVENTS", 3)
    hec.statuses = [200, 503]
    with pytest.raises(sx.DeliveryError, match="batch 2 of 3 failed, 1 delivered"):
        sx.send(sx.build_events(aggregates), _cfg(hec))
    assert len(hec.requests) == 2


def test_check_reads_health_without_the_token(hec):
    cfg = sx.config_from_env({"ANANKE_HEC_URL": hec.url, "ANANKE_HEC_TOKEN": TOKEN,
                              "ANANKE_HEC_CA_BUNDLE": str(hec.ca)})
    assert sx.check(cfg).endswith("reachable, TLS trusted, HTTP 200")
    (request,) = hec.requests
    assert request["path"] == "/services/collector/health"
    assert "Authorization" not in request["headers"]


def test_check_names_an_unreachable_receiver(tmp_path, monkeypatch):
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.setenv(name, "127.0.0.1,localhost")
    server = HTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
    port = server.server_address[1]
    server.server_close()
    cfg = sx.config_from_env({"ANANKE_HEC_URL": f"https://127.0.0.1:{port}"},
                             require_token=False)
    with pytest.raises(sx.DeliveryError, match="unreachable"):
        sx.check(cfg)


def test_the_cli_exit_codes_separate_configuration_guard_and_delivery(
        hec, aggregates, tmp_path, monkeypatch):
    for name in list(os.environ):
        if name.startswith("ANANKE_HEC_"):
            monkeypatch.delenv(name)
    assert sx.main(["--send", "--aggregates", str(aggregates)]) == 2
    monkeypatch.setenv("ANANKE_HEC_URL", hec.url)
    monkeypatch.setenv("ANANKE_HEC_TOKEN", TOKEN)
    monkeypatch.setenv("ANANKE_HEC_CA_BUNDLE", str(hec.ca))
    hec.statuses = [403]
    assert sx.main(["--send", "--aggregates", str(aggregates)]) == 4
    out = tmp_path / "batch.json"
    assert sx.main(["--out", str(out), "--aggregates", str(aggregates)]) == 0
    assert sx.main(["--send-file", str(out)]) == 0
    assert sx.main(["--send-file", str(out), "--index", "pqc"]) == 2
    assert sx.main(["--check"]) == 0


# --------------------------------------------------------------------------- #
# The Splunk content shipped with the export
# --------------------------------------------------------------------------- #
DASHBOARD = REPO / "detection" / "splunk" / "ananke_assessment_dashboard.xml"


def _queries() -> list[tuple[ET.Element, str]]:
    root = ET.parse(DASHBOARD).getroot()
    return [(search, (search.findtext("query") or "")) for search in root.iter("search")]


def test_the_dashboard_stays_inside_the_lab_search_budget():
    """At most six searches dispatched on open, none refreshing: the budget the
    lab set after one dashboard opening took the alert runner's slots."""
    root = ET.parse(DASHBOARD).getroot()
    dispatched = [s for s, _ in _queries() if "base" not in s.attrib and s.findtext("query")]
    assert 1 <= len(dispatched) <= 6
    # Simple XML refreshes from a <refresh> element in a search or from a
    # refresh attribute on the form itself; both are refused.
    assert not list(root.iter("refresh")), "assessment exports change per run, not per minute"
    assert not [e.tag for e in root.iter() if "refresh" in e.attrib]
    bases = {s.attrib["id"] for s, _ in _queries() if "id" in s.attrib}
    assert all(s.attrib["base"] in bases for s, _ in _queries() if "base" in s.attrib)


def test_every_dashboard_count_of_vulnerable_keys_carries_its_unknown():
    for _search, query in _queries():
        for prefix in ("key_vulnerable", "quantum_vulnerable"):
            if f"{prefix}_true" in query:
                assert f"{prefix}_unknown" in query, query
        assert query.count("(") == query.count(")"), query
        assert query.count('"') % 2 == 0, query


def test_the_dashboard_reads_only_ananke_sourcetypes_of_this_schema():
    for search, query in _queries():
        if "base" in search.attrib or not query.strip():
            continue
        assert "sourcetype=ananke:" in query
        assert 'schema="ananke-splunk/1"' in query


# --------------------------------------------------------------------------- #
# The operator's guide, held to the code
# --------------------------------------------------------------------------- #
SPLUNK_MD = REPO / "docs" / "SPLUNK.md"
_TICKED = re.compile(r"`([^`]+)`")


def _table_rows(heading: str) -> list[list[str]]:
    """The rows of the first table under `heading`, as lists of cells."""
    text = SPLUNK_MD.read_text(encoding="utf-8")
    section = text.split(heading, 1)[1].split("\n## ", 1)[0]
    rows = [line for line in section.splitlines() if line.startswith("| ")]
    return [[cell.strip() for cell in row.strip("|").split("|")] for row in rows[2:]]


def test_the_guide_lists_the_same_common_fields_as_the_events():
    text = SPLUNK_MD.read_text(encoding="utf-8")
    sentence = text.split("Every event carries six fields:", 1)[1].split(".", 1)[0]
    assert sorted(_TICKED.findall(sentence)) == sorted(_COMMON)


def test_the_guide_contract_table_matches_the_events(aggregates):
    """CONTRACT pins the events; this pins the document to CONTRACT. A field
    added to one and not the other fails here."""
    documented = {}
    for cells in _table_rows("## The contract"):
        (sourcetype,) = _TICKED.findall(cells[0])
        documented[sourcetype] = set(_TICKED.findall(cells[1]))
    assert set(documented) == set(CONTRACT)
    for sourcetype, fields in CONTRACT.items():
        common = set(_COMMON) - ({"artifact", "artifact_generated_at"}
                                 if sourcetype == sx.ST_RUN else set())
        assert documented[sourcetype] | common == set(fields), sourcetype
        assert not documented[sourcetype] & set(_COMMON), sourcetype


def test_the_guide_maps_each_artefact_to_the_sourcetype_the_code_uses():
    documented = {}
    for cells in _table_rows("## What is exported"):
        artefact = _TICKED.findall(cells[0])
        (sourcetype,) = _TICKED.findall(cells[2])
        documented[artefact[0] if artefact else cells[0]] = sourcetype
    expected = {name: st for name, (st, _builder) in sx._BUILDERS.items()}
    expected["every export"] = sx.ST_RUN
    assert documented == expected
    for name in sx.NOT_EXPORTED:
        assert f"`{name}`" in SPLUNK_MD.read_text(encoding="utf-8")


def _run_stage_7(shell: str, hec: _Hec, tmp_path: Path, token: str):
    """Run the README's Stage 7 blocks, unedited, with the two prompts answered
    on stdin and `pqc-splunk` provided by a shim, so no install is assumed."""
    exe = shutil.which(shell)
    if exe is None:
        pytest.skip(f"{shell} is not installed")
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    stage = readme[readme.index("### Stage 7"):readme.index("### One-shot")]
    script = "\n".join(re.findall(r"```bash\n(.*?)```", stage, re.S))
    assert "IFS= read -rs" in script and "--send-file exports/assessment.json" in script

    shim = tmp_path / "bin" / "pqc-splunk"
    shim.parent.mkdir()
    shim.write_text(f'#!/bin/sh\nexec "{sys.executable}" -m ananke.reporting.splunk_export "$@"\n',
                    encoding="utf-8")
    shim.chmod(0o755)
    # Shadows the real pbcopy, so the block's clipboard step is observed and a
    # test run on a Mac never empties the operator's clipboard.
    clip = tmp_path / "bin" / "pbcopy"
    clip.write_text(f'#!/bin/sh\ncat > /dev/null\ntouch "{tmp_path}/clipboard-emptied"\n',
                    encoding="utf-8")
    clip.chmod(0o755)
    home = tmp_path / "home"
    (home / ".config" / "ananke").mkdir(parents=True)
    (home / ".config" / "ananke" / "hec-ca.pem").write_bytes(hec.ca.read_bytes())
    work = tmp_path / "work"
    work.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith("ANANKE_")}
    env.update({"HOME": str(home), "PATH": f"{shim.parent}{os.pathsep}{env.get('PATH', '')}",
                "PYTHONPATH": str(REPO)})
    proc = subprocess.run([exe, "-c", script], input=f"{hec.url}\n{token}\n", text=True,
                          capture_output=True, cwd=work, env=env, timeout=120)
    return proc, home / ".config" / "ananke" / "hec.token", work


@pytest.mark.parametrize("shell", ["bash", "zsh"])
def test_the_readme_stage_7_blocks_run_as_pasted(shell, hec, tmp_path):
    """The README promises blocks that work exactly as pasted. This runs them
    against the loopback TLS server, in each shell that is installed."""
    proc, token_file, work = _run_stage_7(shell, hec, tmp_path, TOKEN)

    assert proc.returncode == 0, proc.stderr
    assert TOKEN not in proc.stdout + proc.stderr
    assert (tmp_path / "clipboard-emptied").exists()
    assert token_file.read_text(encoding="utf-8") == TOKEN + "\n"
    assert token_file.stat().st_mode & 0o777 == 0o600
    health, post = hec.requests
    assert health["path"] == "/services/collector/health"
    assert "Authorization" not in health["headers"]
    assert post["headers"]["Authorization"] == f"Splunk {TOKEN}"
    reviewed = (work / "exports" / "assessment.json").read_text(encoding="utf-8")
    assert post["body"].decode("utf-8").splitlines() == reviewed.splitlines()


@pytest.mark.parametrize("shell", ["bash", "zsh"])
@pytest.mark.parametrize("token", [f" {TOKEN}", f"{TOKEN} ", "", "a b"])
def test_the_readme_token_block_refuses_whitespace_instead_of_trimming(shell, token, hec,
                                                                      tmp_path):
    """`IFS= read` keeps the stray space a paste brings along, so the block can
    refuse it; a plain `read` would trim it and write a token nobody typed."""
    proc, token_file, _work = _run_stage_7(shell, hec, tmp_path, token)

    assert "STOP: the token is empty or carries whitespace" in proc.stdout
    assert not token_file.exists()
    assert (tmp_path / "clipboard-emptied").exists(), "a refused paste is cleared too"
    assert not [r for r in hec.requests if r["method"] == "POST"], "nothing was sent"
    assert proc.returncode != 0


# --------------------------------------------------------------------------- #
# 0.16.1: no bracketed labels in the tree; provenance stays a field
# --------------------------------------------------------------------------- #
def _bracket(label: str) -> str:
    """Built at run time, so this file passes the lint it tests."""
    return "[" + label + "]"


@pytest.mark.parametrize("label", ["measured", "inference", "Measured", "estimated",
                                   "not found, which is weak evidence", "todo"])
@pytest.mark.parametrize("rel,template", [
    ("a.md", "the figure {} stands"),
    ("b.md", "the figure `{}` stands"),
    ("c.spl", "* Validation status: {} - not run"),
    ("d.yaml", "# limitation {}: keyword classification"),
    ("e.py", '"""Every field is {}."""'),
])
def test_a_bracketed_label_fails_the_prose_lint_in_any_file(label, rel, template):
    """Until 0.16.0 the documents carried 128 of them, and the headers of eleven
    SPL, KQL and dashboard files twelve more."""
    import tests.lint_prose as lint

    assert lint.label_failures({rel: template.format(_bracket(label))})


def test_links_checkboxes_references_and_indexing_are_not_labels():
    import tests.lint_prose as lint

    text = ("[a link](https://github.com/x), [text][ref] and ![alt](a.png)\n"
            "- [x] done\n- [ ] open\n"
            "## [Unreleased]\n"
            + _bracket("unknown") + ": https://example.org/a-reference-definition\n"
            "```\nif seen[unknown]: pass\n```\n")
    assert lint.label_failures({"a.md": text}) == []
    assert lint.label_failures({"a.py": "seen[unknown] = [guess]"}) == []


def test_a_file_the_manifest_pins_by_hash_is_exempt_only_while_the_hash_holds(tmp_path):
    """config/classification.yaml is hashed into the committed selection
    manifest. Editing its comment would cut the only real run off from the
    ruleset behind it, so its label waits for the next run."""
    import hashlib

    import tests.lint_prose as lint

    rules = tmp_path / "config" / "classification.yaml"
    rules.parent.mkdir()
    rules.write_text("# limitation " + _bracket("inference") + ": crude\n", encoding="utf-8")
    manifest = tmp_path / "data" / "aggregates" / "selection_manifest.json"
    manifest.parent.mkdir(parents=True)
    digest = hashlib.sha256(rules.read_bytes()).hexdigest()
    manifest.write_text(json.dumps({"classification": {
        "rules_file": "classification.yaml", "rules_sha256": digest}}), encoding="utf-8")
    assert lint.hash_pinned_files(tmp_path) == {"config/classification.yaml"}

    rules.write_text("# limitation, edited\n", encoding="utf-8")
    assert lint.hash_pinned_files(tmp_path) == set()


def test_the_committed_ruleset_still_matches_the_manifest_hash():
    """The exemption above exists for this file and this hash only."""
    import tests.lint_prose as lint

    assert lint.hash_pinned_files() == {"config/classification.yaml"}


def test_an_spl_status_that_does_not_mention_a_live_indexer_fails(tmp_path):
    """The bracketed status said validated or not in one token. The sentence
    that replaced it has to say the same thing in words."""
    import tests.validate_spl as spl

    header = "* Question: x\n* Source: y\n"
    body = 'index=z | where quantum_vulnerable!="false"\n'
    for status, ok in (("not run against a live indexer.", True),
                       ("tests pin the event shape; the search\n* has not run "
                        "against a live indexer (T29).", True),
                       ("ran against a live indexer on 2026-12-01.", True),
                       ("field names from Zeek documentation.", False),
                       (_bracket("inference"), False)):
        path = tmp_path / "s.spl"
        path.write_text(header + f"* Validation status: {status}\n" + body, encoding="utf-8")
        assert (spl.check(path) == []) is ok, status
    path.write_text(header + body, encoding="utf-8")
    assert any("missing validation status" in p for p in spl.check(path))


_PROVENANCE_ASSIGNMENT_RE = re.compile(r"""\b\w*provenance["']?\s*(?::\s*str\s*)?[:=]""")
_LITERAL_RE = re.compile(r"""["']([a-z_]+)["']""")
_YAML_PROVENANCE_RE = re.compile(r"^\s*provenance:\s*([a-z_]+)\s*$", re.M)


def _emitted_provenance_values() -> set[str]:
    """Every value the code or its configuration can put in a provenance field."""
    values: set[str] = set()
    for path in sorted((REPO / "ananke").rglob("*.py")):
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.lstrip().startswith("#") or not _PROVENANCE_ASSIGNMENT_RE.search(line):
                continue
            values |= {v for v in _LITERAL_RE.findall(line) if "provenance" not in v}
    for path in sorted([*(REPO / "ananke").rglob("*.yaml"), *(REPO / "config").glob("*.yaml")]):
        values |= set(_YAML_PROVENANCE_RE.findall(path.read_text(encoding="utf-8")))
    return values


def test_the_readme_lists_the_provenance_values_the_code_emits():
    """The labels left the prose; the field stayed in every record and event.
    The README lists its values once, and this holds the list to the code."""
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    section = readme.split("## Provenance field", 1)[1].split("\n## ", 1)[0]
    documented = set(re.findall(r"^- `([a-z_]+)`:", section, re.M))
    emitted = _emitted_provenance_values()
    assert {"measured", "reported", "inference", "assumption"} <= emitted
    assert documented == emitted


def test_the_markdown_report_states_provenance_in_words():
    """The report opened with a legend of bracketed labels and put one in the
    heading of each data section until 0.16.0."""
    import tests.lint_prose as lint
    from ananke.reporting import build_report

    text = build_report.build()
    assert "Provenance legend" not in text
    assert lint.label_failures({"report.md": text}) == []
    assert build_report.READING in text


def test_the_html_report_carries_no_provenance_chip():
    from ananke.reporting.html_report import render_html

    sectors = {"generated_at": "2026-12-20", "modality": "D_first_party_offline",
               "provenance": "reported", "sectors": {},
               "disclosure_policy": {"first_party_estate": True}}
    out = render_html(sectors, None, [])
    assert 'class="chip"' not in out
    assert "certificates the operator supplied" in out
