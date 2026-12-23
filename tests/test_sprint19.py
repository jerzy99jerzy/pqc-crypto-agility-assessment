"""Sprint 19: a selection built from named entities instead of domain keywords.

The ranking selection reads a sector off a domain name, so it picked faculty
sites and small services, gave healthcare 2 hosts and legal services 1, and the
sectors of the National Cybersecurity System Act it does not name (transport,
water, digital infrastructure) were missing. `pqc-select --seed` takes a seed
list instead: entities per sector, each sector citing the frame they were taken
from, a public register or a named group of operators.

The seed names organisations and stays out of the repository like the targets
file. The manifest records its SHA-256, the counts and the frame names, and no
domain, entity name or URL. A seed that would make an unfair or unauditable
sample is refused: a malformed or repeated domain, a sector label that is not a
plain token, a frame cited but not defined, a minimum that disagrees with the
command.

The prose lint reads the manifest that pins the classification rules at HEAD,
so the manifest a run writes into the working tree leaves the exemption of the
committed ruleset in place until it is itself committed.

New names are read inside each test, so that against 0.18.0 every test fails on
its own.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from ananke.collectors import passive_cert, select_targets, store
from ananke.reporting import build_report, splunk_export

EXAMPLE = Path(__file__).resolve().parents[1] / "config" / "seed.example.yaml"


def _seed(tmp_path: Path, **overrides) -> Path:
    doc = {
        "version": 1,
        "built": "2026-12-23",
        "min_bucket": 5,
        "frames": {
            "register": {"name": "Register of supervised banks, May 2026",
                         "url": "https://example.org/register.pdf"},
            "operators": "Largest water utilities. https://example.net/water",
        },
        "sectors": {
            "finance": {"frames": ["register"],
                        "entities": {f"bank{i}.example.com": f"Bank {i}" for i in range(6)}},
            "water": {"frames": ["operators"],
                      "entities": {f"water{i}.example.org": f"Water {i}" for i in range(3)}},
        },
    }
    doc.update(overrides)
    path = tmp_path / "seed.yaml"
    path.write_text(yaml.safe_dump(doc, allow_unicode=True, sort_keys=False), encoding="utf-8")
    return path


def test_a_seed_becomes_targets_and_a_manifest_that_names_no_domain(tmp_path):
    sectors, manifest = select_targets.select_from_seed(_seed(tmp_path), 5)
    assert sectors["finance"] == sorted(f"bank{i}.example.com" for i in range(6))
    assert manifest["sector_counts"] == {"finance": 6, "water": 3}
    assert manifest["undersized_sectors"] == ["water"]
    assert manifest["source"]["kind"] == "seed"
    assert manifest["source"]["entities"] == 9
    assert manifest["source"]["frames"]["operators"] == {"name": "Largest water utilities",
                                                         "sectors": ["water"]}
    assert manifest["classification"]["method"] == "seed"
    assert manifest["classification"]["sector_count_ranges"]["finance"] == {"min": 6, "max": 6}
    assert manifest["provenance"] == "reported"
    text = json.dumps(manifest)
    for absent in ("example.com", "example.org", "example.net", "Bank 1", "https://"):
        assert absent not in text


@pytest.mark.parametrize("change, message", [
    ({"sectors": {"finance": {"frames": ["register"],
                              "entities": {"bank one.example.com": "x"}}}}, "is not a domain name"),
    ({"sectors": {"finance": {"frames": ["register"], "entities": {"a.example.com": "x"}},
                  "water": {"frames": ["operators"], "entities": {"a.example.com": "y"}}}},
     "is listed under finance and water"),
    ({"sectors": {"Fin.Ance": {"frames": ["register"], "entities": {"a.example.com": "x"}}}},
     "is not a plain token"),
    ({"sectors": {"finance": {"frames": ["nowhere"], "entities": {"a.example.com": "x"}}}},
     "frame 'nowhere' is not defined"),
    ({"sectors": {"finance": {"entities": {"a.example.com": "x"}}}}, "no frame cited"),
    ({"min_bucket": 3}, "make them agree"),
])
def test_a_seed_that_would_make_an_unauditable_sample_is_refused(tmp_path, change, message):
    with pytest.raises(select_targets.SeedError, match=message):
        select_targets.select_from_seed(_seed(tmp_path, **change), 5)


def test_the_committed_example_seed_is_valid():
    sectors, manifest = select_targets.select_from_seed(EXAMPLE, 5)
    assert sum(len(v) for v in sectors.values()) == manifest["source"]["entities"] == 3


def test_the_seed_command_writes_both_files_and_keeps_a_targets_file_without_force(tmp_path):
    seed = _seed(tmp_path)
    targets, manifest = tmp_path / "targets.yaml", tmp_path / "manifest.json"
    common = ["--seed", str(seed), "--targets-out", str(targets), "--manifest-out", str(manifest)]
    assert select_targets.main(common) == 0
    assert yaml.safe_load(targets.read_text(encoding="utf-8"))["sectors"]["water"] == [
        f"water{i}.example.org" for i in range(3)]
    assert json.loads(manifest.read_text(encoding="utf-8"))["source"]["kind"] == "seed"
    assert select_targets.main(common) == 3
    assert select_targets.main([*common, "--force"]) == 0
    with pytest.raises(SystemExit):
        select_targets.main([*common, "--ranking", str(seed)])


def test_a_refused_seed_writes_nothing(tmp_path):
    seed = _seed(tmp_path, min_bucket=3)
    targets, manifest = tmp_path / "targets.yaml", tmp_path / "manifest.json"
    assert select_targets.main(["--seed", str(seed), "--targets-out", str(targets),
                                "--manifest-out", str(manifest)]) == 3
    assert not targets.exists() and not manifest.exists()


def test_ranges_from_accepts_a_seed_manifest_and_leaves_it_unchanged(tmp_path):
    seed = _seed(tmp_path)
    targets, manifest = tmp_path / "targets.yaml", tmp_path / "manifest.json"
    select_targets.main(["--seed", str(seed), "--targets-out", str(targets),
                         "--manifest-out", str(manifest)])
    before = manifest.read_bytes()
    assert select_targets.main(["--ranges-from", str(targets),
                                "--manifest-out", str(manifest)]) == 0
    assert manifest.read_bytes() == before


def test_the_report_describes_a_seed_selection_by_its_frames():
    _sectors, manifest = select_targets.select_from_seed(EXAMPLE, 5)
    text = build_report.section_selection(manifest)
    assert "Seed list `seed.example.yaml`" in text
    assert "| Register A of supervised banks, January 2026 | finance |" in text
    assert "| finance (below minimum bucket, suppressed downstream) | 2 |" in text
    assert "rule order moves no count" in text
    assert "example.com" not in text


def test_the_report_lists_frames_in_the_order_of_the_sectors_citing_them(tmp_path):
    """Frames sorted by an identifier the report never shows read in no order a
    reader can follow; they stand where their first sector stands."""
    _sectors, manifest = select_targets.select_from_seed(_seed(tmp_path), 5)
    text = build_report.section_selection(manifest)
    assert text.index("| Register of supervised banks, May 2026 | finance |") \
        < text.index("| Largest water utilities | water |")
    assert text.index("| finance | 6 |") < text.index("| water (below minimum")


def test_the_splunk_selection_event_still_builds_from_a_seed_manifest():
    _sectors, manifest = select_targets.select_from_seed(EXAMPLE, 5)
    event = splunk_export._selection_events(manifest, "export-1")[0]
    assert event["ranking_file"] == "seed.example.yaml"
    assert event["sector_counts"] == {"finance": 2, "telecom": 1}


def test_the_new_sectors_have_a_horizon_and_aggregate(tmp_path, monkeypatch):
    cfg = yaml.safe_load((Path(passive_cert.__file__).resolve().parents[1]
                          / "scoring" / "weights.yaml").read_text(encoding="utf-8"))
    horizons = cfg["confidentiality_horizon_years"]["by_sector"]
    assert {"transport", "water", "digital_infrastructure", "postal"} <= set(horizons)
    raw, agg = tmp_path / "raw", tmp_path / "agg"
    monkeypatch.setattr(passive_cert, "RAW_DIR", raw)
    monkeypatch.setattr(passive_cert, "AGG_DIR", agg)
    hs = store.HostStore(raw)
    for i in range(5):
        hs.write(f"h{i}.example.com", {
            "host": f"h{i}.example.com", "sector": "digital_infrastructure",
            "modality": "passive", "collected_at": "2026-12-22T00:00:00+00:00",
            "collection_status": store.COLLECTED, "certificates": [], "errors": []})
    payload = json.loads(passive_cert.aggregate(min_bucket=5).read_text(encoding="utf-8"))
    assert payload["disclosure_policy"]["suppressed_sectors"] == ["digital_infrastructure"]
    assert select_targets.DOMAIN_RE.match("airport.gdansk.pl")


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_a_run_manifest_in_the_working_tree_keeps_the_pin_until_it_is_committed(tmp_path):
    """The exemption of the pinned ruleset belongs to the commit. Read from the
    working tree, it ended as soon as a collection run wrote its own manifest,
    and the lint failed on a comment the run never touched."""
    import tests.lint_prose as lint

    def git(*args: str) -> None:
        subprocess.run(["git", "-C", str(tmp_path), "-c", "user.name=t",
                        "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false",
                        "-c", "core.hooksPath=/dev/null", *args],
                       check=True, capture_output=True)

    rules = tmp_path / "config" / "classification.yaml"
    rules.parent.mkdir()
    rules.write_text("# limitation: crude\n", encoding="utf-8")
    manifest = tmp_path / "data" / "aggregates" / "selection_manifest.json"
    manifest.parent.mkdir(parents=True)
    manifest.write_text(json.dumps({"classification": {
        "rules_file": "classification.yaml",
        "rules_sha256": hashlib.sha256(rules.read_bytes()).hexdigest()}}), encoding="utf-8")
    git("init", "-q")
    git("add", "config", "data")
    git("commit", "-q", "-m", "ranking run")

    manifest.write_text(json.dumps({"classification": {"method": "seed"}}), encoding="utf-8")
    assert lint.hash_pinned_files(tmp_path) == {"config/classification.yaml"}

    git("commit", "-q", "-am", "seed run")
    assert lint.hash_pinned_files(tmp_path) == set()
