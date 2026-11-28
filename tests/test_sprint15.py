"""Sprint 15 and its patch releases: the layout exemption applied both ways
(0.15.1), report drift and the version string (0.15.2), citation hosts in
prose (0.15.3), the prose lint (0.15.4), one suppression threshold per run
(0.15.5), fingerprints caught by value (0.15.6), and the layout check on a
checkout without `.git` (0.15.7)."""
import subprocess

import pytest


def _git_available() -> bool:
    try:
        subprocess.run(["git", "--version"], capture_output=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return False
    return True


def test_ignored_output_directory_is_not_expected_in_the_map(tmp_path, monkeypatch):
    """A git-ignored directory that exists on disk must not fail the layout
    check.

    v0.14.3 derived the exemption from gitignore for paths the map draws but
    the tree lacks, and left the opposite direction reading a hand-written
    SKIP_PARTS. `runs/`, added for run logs, was ignored by git, absent from
    SKIP_PARTS, and broke `make verify` on the first real run. The rule now
    reads the same way in both directions: if the repository ignores a path,
    the map is not expected to draw it.
    """
    import tests.lint_layout as lint

    if not _git_available():
        pytest.skip("git not present in this environment")

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True,
                   capture_output=True)
    (tmp_path / ".gitignore").write_text("runs/\n", encoding="utf-8")
    (tmp_path / "ananke").mkdir()
    (tmp_path / "ananke" / "real.py").write_text("", encoding="utf-8")
    (tmp_path / "runs" / "20260806-1010").mkdir(parents=True)
    (tmp_path / "runs" / "20260806-1010" / "collect.log").write_text(
        "", encoding="utf-8")
    (tmp_path / "README.md").write_text(
        "```\npqc-crypto-agility-assessment/\n"
        "├── ananke/\n│   └── real.py\n```\n", encoding="utf-8")

    monkeypatch.setattr(lint, "ROOT", tmp_path)
    monkeypatch.setattr(lint, "README", tmp_path / "README.md")

    expected = lint._expected_names()
    assert "runs" not in expected
    assert "20260806-1010" not in expected
    assert "real.py" in expected


# --------------------------------------------------------------------------- #
# 0.15.2: the package's description of itself, in the places a reader meets it
# --------------------------------------------------------------------------- #
def _sectors(first_party: bool) -> dict:
    return {
        "generated_at": "2026-11-15T00:00:00+00:00",
        "modality": "D_first_party_offline" if first_party else "A_passive_public_ct",
        "provenance": "reported" if first_party else "measured",
        "milestone": {"date": "2030-12-31"},
        "disclosure_policy": {"first_party_estate": first_party},
        "sectors": {"logistics": {
            "hosts_observed": 5, "hosts_with_certificate": 5,
            "self_resolving_via_rotation": 3, "intervention_required": 2,
            "rotation_bands": {"<=100d": 3, ">1100d": 2},
            "rotation_stats": {"median": 90, "min": 47, "max": 1200,
                               "rotations_before_milestone": 16.0},
            "valid_beyond_milestone": {"True": 2, "False": 3},
            "issuers": {"Example Trust Services": 5},
        }},
    }


def test_package_version_is_the_distribution_version():
    """`ananke.__version__` still said 0.10.0 in the twelve tagged releases after
    0.10.0. It is now read from the installed distribution, so pyproject.toml is
    the only place the version is written."""
    from importlib.metadata import version

    import ananke

    assert ananke.__version__ == version("pqc-crypto-agility-assessment")


def test_markdown_report_prints_the_shared_limitations_only():
    """The markdown report kept "Cryptography at rest." and "HSMs." in 0.13.0,
    which found the flat at-rest claim false, and in the seven tagged releases
    after it. It now prints the shared list, and the retired lines are gone."""
    from ananke.reporting.build_report import build
    from ananke.reporting.limitations import LIMITATIONS

    text = build()
    for _, sentence in LIMITATIONS:
        assert f"- {sentence}" in text
    assert "- Cryptography at rest.\n" not in text
    assert "- HSMs.\n" not in text


def test_html_report_prints_the_shared_limitations():
    from ananke.reporting.html_report import esc, render_html
    from ananke.reporting.limitations import LIMITATIONS

    out = render_html(_sectors(first_party=False), None, [])
    for _, sentence in LIMITATIONS:
        assert esc(sentence) in out
    assert "Cryptography at rest, HSMs" not in out


def test_html_header_states_the_chart_read_when_there_is_one():
    """The header said "host-level data was not read by this renderer" while
    the first-party chart embedded date pairs taken from the raw store."""
    from ananke.reporting.html_report import render_html

    pairs = [{"nb": "2026-01-01", "na": "2026-04-01"}]
    with_chart = render_html(_sectors(first_party=True), None, pairs)
    assert 'id="horizon"' in with_chart
    assert "plus certificate validity dates" in with_chart
    assert "not read for this report" not in with_chart

    third_party = render_html(_sectors(first_party=False), None, pairs)
    assert 'id="horizon"' not in third_party
    assert "not read for this report" in third_party


def test_limitations_lint_fails_when_report_list_and_registry_disagree():
    """Bidirectional, like the README check: a registered claim missing from
    the report list fails, and so does a report entry nothing registers."""
    import tests.lint_limitations as lint
    from ananke.reporting.limitations import LIMITATIONS

    assert lint.report_list_failures(LIMITATIONS) == []
    assert lint.report_list_failures(LIMITATIONS[1:]), "a missing entry must fail"
    extra = LIMITATIONS + (("Nothing registers this claim", "Unchecked."),)
    assert lint.report_list_failures(extra), "an unregistered entry must fail"


# --------------------------------------------------------------------------- #
# 0.15.3: citation hosts in the prose scan, and nowhere else
# --------------------------------------------------------------------------- #
def test_a_cited_source_passes_the_prose_scan():
    """No document linked a source before 0.15.3: the prose scan rejected every
    hostname, so citations were names and dates a reader could not follow."""
    from ananke.collectors.disclosure import scan_text

    text = ("Identifiers per [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881), "
            "attack in [ePrint 2026/1593](https://eprint.iacr.org/2026/1593).")
    assert scan_text(text) == []


def test_citation_hosts_still_fail_the_structural_guard():
    """The admission is prose-only. A citation host inside collected data is a
    host identifier like any other."""
    from ananke.collectors.disclosure import (
        _PROSE_CITATIONS,
        DisclosureViolation,
        assert_no_host_identifiers,
    )

    for host in sorted(_PROSE_CITATIONS):
        with pytest.raises(DisclosureViolation):
            assert_no_host_identifiers({"source": f"https://{host}/x"})


def test_citation_entries_are_tokens_the_scanner_produces():
    """An entry the regex can never yield is dead weight (the sprint 8 lesson
    about ALLOWED_TOKENS). Each one must come back whole from a URL."""
    from ananke.collectors.disclosure import _PROSE_CITATIONS, HOSTNAME_RE

    for host in sorted(_PROSE_CITATIONS):
        assert HOSTNAME_RE.findall(f"see https://{host}/path") == [host]


def test_citation_admission_is_exact_not_by_suffix():
    """A host that merely contains a cited name is not a citation."""
    from ananke.collectors.disclosure import scan_text

    assert scan_text("https://www.rfc-editor.org.attacker.pl/rfc9881") != []
    assert scan_text("https://mirror-eprint.iacr.org.example.pl/") != []


# --------------------------------------------------------------------------- #
# 0.15.4: the prose lint, and the disclosure scan over every tracked document
# --------------------------------------------------------------------------- #
EM_DASH = chr(0x2014)  # built from its code point, so this file passes the lint
TICK = "`"


def _span(label: str) -> str:
    return TICK + "[" + label + "]" + TICK


def test_em_dash_and_the_escapes_that_render_one_fail_the_prose_lint():
    """By 0.15.1 the tree held 28, one in the heading of every sector section of
    the HTML report. An escape counts because the reports are not tracked."""
    import tests.lint_prose as lint

    assert lint.em_dash_failures({"a.md": "one" + EM_DASH + "two"}) == ["a.md:1: em-dash"]
    for escape in ("\\" + "u2014", "\\" + "N{EM DASH}", "&" + "mdash;", "&#" + "8212;"):
        assert lint.em_dash_failures({"r.py": f'x = "{escape}"'}), escape
    # The rule is the em-dash. A hyphen and an en-dash are ordinary punctuation.
    assert lint.em_dash_failures({"a.md": "pp. 3-5, 2020" + chr(0x2013) + "2026"}) == []


def test_a_label_outside_the_closed_set_fails_the_prose_lint():
    """Three documents stated the label set differently until 0.15.3."""
    import tests.lint_prose as lint

    good = " ".join(_span(x) for x in (
        "measured", "not found, which is weak evidence of absence",
        "measured, verified 2026-08-06", "unknown"))
    assert lint.label_failures({"a.md": good, "b.py": good}) == []
    assert lint.label_failures({"b.py": _span("estimated")}), "not in the set"
    assert lint.label_failures({"a.md": _span("Measured")}), "case is part of the label"
    assert lint.label_failures({"a.md": "the figure [guess] stands"}), "bare, in markdown"


def test_links_checkboxes_headings_and_code_are_not_labels():
    """The bare form is checked in markdown only, and only where it can be
    nothing else."""
    import tests.lint_prose as lint

    text = ("[a link](https://github.com/x), [text][ref] and ![alt](a.png)\n"
            "- [x] done\n- [ ] open\n"
            "## [Unreleased]\n"
            "```\nif seen[label]: pass\n```\n")
    assert lint.label_failures({"a.md": text}) == []
    assert lint.label_failures({"a.py": "seen[label] = [guess]"}) == []


def test_readme_states_the_label_set_the_lint_enforces():
    """The set is written once, in the README's Provenance convention, and the
    lint's copy is held to it."""
    import tests.lint_prose as lint

    readme = (lint.ROOT / "README.md").read_text(encoding="utf-8")
    section = readme.split("## Provenance convention", 1)[1].split("\n## ", 1)[0]
    assert {m.group(1) for m in lint.SPAN_LABEL_RE.finditer(section)} == lint.VOCABULARY


def test_an_allowlist_entry_no_document_needs_fails_the_prose_lint():
    """Two infrastructure hosts were unused from sprint 10, when they were added,
    to 0.15.4."""
    import tests.lint_prose as lint

    docs = {"a.md": "Per [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881)."}
    cited = frozenset({"www.rfc-editor.org"})
    assert lint.allowlist_failures(docs, cited, frozenset()) == []
    unused = lint.allowlist_failures(docs, cited | {"arxiv.org"}, frozenset())
    assert len(unused) == 1 and "arxiv.org" in unused[0]
    # Inside a code span the scan never reads the host, so it keeps no entry alive.
    in_code = {"a.md": TICK + "https://arxiv.org/abs/2606.16473" + TICK}
    assert lint.allowlist_failures(in_code, frozenset({"arxiv.org"}), frozenset())


def test_the_disclosure_lint_scans_every_tracked_markdown_file():
    """Until 0.15.4 it read docs/*.md and three root files from a list, and five
    tracked documents were never scanned."""
    if not _git_available():
        pytest.skip("git not available")
    import tests.lint_disclosure as lint

    out = subprocess.run(["git", "ls-files", "*.md"], cwd=lint.REPO_ROOT,
                         capture_output=True, text=True)
    if out.returncode != 0 or not out.stdout.strip():
        pytest.skip("not a git checkout")
    scanned = {p.relative_to(lint.REPO_ROOT).as_posix() for p in lint.prose_files()}
    assert scanned == set(out.stdout.split())
    assert {"CHANGELOG.md", "ENGINEERING.md", "LICENSING.md", "SECURITY.md",
            "detection/README.md"} <= scanned


def test_an_empty_file_list_fails_both_lints(monkeypatch):
    """A check over zero files finds nothing, and nothing must not read as a pass."""
    import tests.lint_disclosure as disclosure
    import tests.lint_prose as prose

    monkeypatch.setattr(prose, "tracked_files", lambda root=prose.ROOT: [])
    assert prose.main() == 1
    monkeypatch.setattr(disclosure, "tracked_files", lambda root=None: [])
    assert disclosure.check_docs(set())


# --------------------------------------------------------------------------- #
# 0.15.5: one suppression threshold per run, counted on hosts with a
# certificate (T19)
# --------------------------------------------------------------------------- #
import json  # noqa: E402

from ananke.collectors import passive_cert  # noqa: E402
from ananke.collectors.disclosure import (  # noqa: E402
    DEFAULT_MIN_BUCKET,
    DisclosureViolation,
    ThresholdMismatch,
    resolve_min_bucket,
)
from ananke.collectors.store import HostStore  # noqa: E402

_CERT = {
    "key_algorithm": "RSA", "key_parameter": 2048, "key_quantum_vulnerable": True,
    "signature_algorithm": "sha256WithRSAEncryption",
    "signature_quantum_vulnerable": True, "valid_beyond_milestone": False,
    "validity_days": 89, "not_after": "2027-01-01T00:00:00+00:00",
    "issuer_o": "Example Trust Services",
}


def _dirs(tmp_path, monkeypatch, selected: int | None = 5):
    import ananke.scoring.hndl_score as hs
    raw, agg = tmp_path / "raw", tmp_path / "agg"
    raw.mkdir()
    agg.mkdir()
    for module in (passive_cert, hs):
        monkeypatch.setattr(module, "RAW_DIR", raw)
        monkeypatch.setattr(module, "AGG_DIR", agg)
    if selected is not None:
        (agg / "selection_manifest.json").write_text(
            json.dumps({"min_bucket_size": selected}), encoding="utf-8")
    return raw, agg


def _write(raw, sector: str, with_cert: int, without_cert: int = 0,
           modality: str = "passive") -> None:
    store = HostStore(raw)
    for i in range(with_cert):
        host = f"c{i}.{sector}.test"
        store.write(host, {"host": host, "sector": sector, "modality": modality,
                           "certificates": [dict(_CERT)]})
    for i in range(without_cert):
        host = f"n{i}.{sector}.test"
        store.write(host, {"host": host, "sector": sector, "modality": modality,
                           "certificates": []})


def _aggregate(**kwargs) -> dict:
    return json.loads(passive_cert.aggregate(**kwargs).read_text(encoding="utf-8"))


def test_the_threshold_counts_hosts_with_a_certificate(tmp_path, monkeypatch):
    """The shape of the 2026-08-06 field run: 12 hosts observed in education, 3
    with a certificate. Every labelled counter in the bucket described the 3,
    and 0.15.4 published them because it counted the 12."""
    raw, _ = _dirs(tmp_path, monkeypatch)
    _write(raw, "education", with_cert=3, without_cert=9)
    payload = _aggregate()
    assert payload["sectors"] == {}
    policy = payload["disclosure_policy"]
    assert policy["suppressed_sectors"] == ["education"]
    assert policy["min_bucket_size"] == 5
    assert policy["min_bucket_counts"] == "hosts_with_certificate"


def test_aggregation_adopts_the_threshold_the_selection_recorded(tmp_path, monkeypatch):
    raw, _ = _dirs(tmp_path, monkeypatch, selected=6)
    _write(raw, "finance", with_cert=6)
    _write(raw, "legal", with_cert=5)
    payload = _aggregate()
    policy = payload["disclosure_policy"]
    assert set(payload["sectors"]) == {"finance"}
    assert policy["suppressed_sectors"] == ["legal"]
    assert policy["threshold_source"] == "selection_manifest"
    assert policy["selection_min_bucket"] == 6
    assert policy["override_reason"] is None


def test_aggregation_refuses_a_threshold_the_selection_did_not_record(tmp_path, monkeypatch):
    """The 2026-08-06 run aggregated at 1 against a manifest recorded at 5 and
    nothing noticed. The same call now fails, and writes nothing."""
    raw, agg = _dirs(tmp_path, monkeypatch)
    _write(raw, "education", with_cert=3, without_cert=9)
    with pytest.raises(ThresholdMismatch):
        passive_cert.aggregate(min_bucket=1)
    assert not (agg / "sectors.json").exists()


def test_an_override_with_a_reason_is_recorded_in_the_aggregate(tmp_path, monkeypatch):
    raw, _ = _dirs(tmp_path, monkeypatch)
    _write(raw, "finance", with_cert=3)
    reason = "pilot sample agreed at three hosts per sector"
    payload = _aggregate(min_bucket=3, override_reason=reason)
    policy = payload["disclosure_policy"]
    assert "finance" in payload["sectors"]
    assert policy["threshold_source"] == "override"
    assert policy["min_bucket_size"] == 3
    assert policy["selection_min_bucket"] == 5
    assert policy["override_reason"] == reason


def test_an_override_reason_is_guarded_like_any_other_value(tmp_path, monkeypatch):
    raw, agg = _dirs(tmp_path, monkeypatch)
    _write(raw, "finance", with_cert=3)
    with pytest.raises(DisclosureViolation):
        passive_cert.aggregate(min_bucket=3, override_reason="asked for by acme-bank.pl")
    assert not (agg / "sectors.json").exists()


def test_aggregation_and_scoring_suppress_the_same_sectors(tmp_path, monkeypatch):
    """0.15.4 published education in the aggregate and suppressed it in the
    scores, from one store: two stages, two defaults, two counted populations."""
    import ananke.scoring.hndl_score as hs
    raw, _ = _dirs(tmp_path, monkeypatch)
    _write(raw, "education", with_cert=3, without_cert=9)
    _write(raw, "finance", with_cert=5)
    agg_policy = _aggregate()["disclosure_policy"]
    scores = hs.score_from_store(hs.load_config())
    assert set(scores["sectors"]) == {"finance"}
    assert scores["disclosure_policy"]["suppressed_sectors"] == agg_policy["suppressed_sectors"]
    for key in ("min_bucket_size", "min_bucket_counts", "threshold_source",
                "selection_min_bucket"):
        assert scores["disclosure_policy"][key] == agg_policy[key]


def test_scoring_refuses_a_threshold_the_selection_did_not_record(tmp_path, monkeypatch):
    import ananke.scoring.hndl_score as hs
    raw, _ = _dirs(tmp_path, monkeypatch)
    _write(raw, "finance", with_cert=5)
    with pytest.raises(ThresholdMismatch):
        hs.score_from_store(hs.load_config(), min_bucket=3)


def test_a_first_party_estate_is_not_held_to_the_selection_threshold(tmp_path, monkeypatch):
    """A committed CT manifest sits in data/aggregates/ in every checkout. It
    must not suppress an operator's own two-host estate, in the aggregate or,
    as 0.15.4 did, in the scores."""
    import ananke.scoring.hndl_score as hs
    raw, _ = _dirs(tmp_path, monkeypatch)
    _write(raw, "logistics", with_cert=2, modality="first_party_offline")
    payload = _aggregate(min_bucket=5)
    assert "logistics" in payload["sectors"]
    assert payload["disclosure_policy"]["threshold_source"] == "first_party_estate"
    assert payload["disclosure_policy"]["min_bucket_size"] == 1
    scores = hs.score_from_store(hs.load_config())
    assert "logistics" in scores["sectors"]


def test_a_manifest_that_cannot_be_read_fails_closed(tmp_path, monkeypatch):
    raw, agg = _dirs(tmp_path, monkeypatch, selected=None)
    (agg / "selection_manifest.json").write_text("{not json", encoding="utf-8")
    _write(raw, "finance", with_cert=6)
    with pytest.raises(ThresholdMismatch):
        passive_cert.aggregate()


def test_without_a_manifest_the_argument_or_the_default_applies(tmp_path, monkeypatch):
    raw, _ = _dirs(tmp_path, monkeypatch, selected=None)
    _write(raw, "finance", with_cert=DEFAULT_MIN_BUCKET)
    policy = _aggregate()["disclosure_policy"]
    assert (policy["threshold_source"], policy["min_bucket_size"]) == ("default", 5)
    policy = _aggregate(min_bucket=2)["disclosure_policy"]
    assert (policy["threshold_source"], policy["min_bucket_size"]) == ("argument", 2)


def test_override_reasons_are_only_accepted_where_they_override():
    with pytest.raises(ThresholdMismatch):
        resolve_min_bucket(5, 5, "nothing to override")
    with pytest.raises(ThresholdMismatch):
        resolve_min_bucket(5, None, "no manifest to override")
    with pytest.raises(ThresholdMismatch):
        resolve_min_bucket(0, None)
    with pytest.raises(ThresholdMismatch):
        resolve_min_bucket(3, 5, "x" * 201)


def test_the_collector_cli_exits_2_on_a_threshold_mismatch(tmp_path, monkeypatch):
    raw, agg = _dirs(tmp_path, monkeypatch)
    _write(raw, "finance", with_cert=6)
    assert passive_cert.main(["--aggregate-only", "--min-bucket", "1"]) == 2
    assert not (agg / "sectors.json").exists()


def test_the_committed_aggregate_holds_the_reconciled_policy():
    """An executable claim about committed data, because a code fix does not
    clean what is already in the tree: every emitted sector clears the
    threshold on hosts with a certificate, and the threshold is the one the
    selection recorded unless an override says why."""
    from ananke.collectors.passive_cert import AGG_DIR
    sectors = json.loads((AGG_DIR / "sectors.json").read_text(encoding="utf-8"))
    manifest = json.loads(
        (AGG_DIR / "selection_manifest.json").read_text(encoding="utf-8"))
    policy = sectors["disclosure_policy"]
    if not policy.get("first_party_estate"):
        if policy.get("threshold_source") == "override":
            assert policy.get("override_reason")
        else:
            assert policy["min_bucket_size"] == manifest["min_bucket_size"]
        assert policy.get("min_bucket_counts") == "hosts_with_certificate"
    for name, agg in sectors["sectors"].items():
        assert agg["hosts_with_certificate"] >= policy["min_bucket_size"], name


# --------------------------------------------------------------------------- #
# 0.15.6: certificate fingerprints caught by value (T25)
# --------------------------------------------------------------------------- #
import hashlib  # noqa: E402

from ananke.collectors.disclosure import (  # noqa: E402
    assert_no_host_identifiers,
    scan_text,
)

_FP = hashlib.sha256(b"a certificate nobody should be able to look up").hexdigest()
_FP_COLON = ":".join(_FP[i:i + 2] for i in range(0, 64, 2)).upper()


@pytest.mark.parametrize("payload", [
    {"note": _FP},
    {"note": f"replaced the certificate {_FP} last week"},
    {"rows": [{"fingerprint": _FP.upper()}]},
    {"note": f"SHA256 Fingerprint={_FP_COLON}"},
])
def test_a_fingerprint_fails_the_structural_guard_in_any_position(payload):
    """Probed on 2026-11-15: rejected under `sha256`, passed under any other key
    and inside a string. A fingerprint resolves to its host through CT."""
    with pytest.raises(DisclosureViolation):
        assert_no_host_identifiers(payload)


@pytest.mark.parametrize("value", [
    hashlib.sha1(b"x").hexdigest(),              # 40 hex: a git commit, a SHA-1
    hashlib.md5(b"x").hexdigest(),               # 32 hex: a UUID without dashes
    hashlib.sha512(b"x").hexdigest(),            # 128 hex: no 64-digit window
    "OpenSSL 3.5.0 and NSS 3.118",
    "deadbeef" * 7,                              # 56 hex
])
def test_hex_that_is_not_a_fingerprint_still_passes(value):
    assert_no_host_identifiers({"note": value})


def test_the_manifest_hashes_pass_at_their_paths_and_nowhere_else():
    manifest = {"source": {"file_sha256": _FP},
                "classification": {"rules_sha256": _FP}}
    assert_no_host_identifiers(manifest)
    with pytest.raises(DisclosureViolation):
        assert_no_host_identifiers({"source": {"checksum": _FP}})
    with pytest.raises(DisclosureViolation):
        assert_no_host_identifiers({"classification": {"rules_sha256": _FP,
                                                       "leaf_sha256": _FP}})


def test_the_prose_scan_reports_a_fingerprint_outside_code():
    assert scan_text(f"The leaf was {_FP}.") == [_FP]
    assert scan_text(f"The leaf was `{_FP}`.") == []


# --------------------------------------------------------------------------- #
# 0.15.7: the layout check on a checkout without .git (T22)
# --------------------------------------------------------------------------- #
import shutil  # noqa: E402
import sys  # noqa: E402
from pathlib import Path as _Path  # noqa: E402

_REPO = _Path(__file__).resolve().parents[1]


def _tracked_copy(dest: _Path) -> _Path:
    """The tracked working tree, without .git: what `git archive` or a Docker
    COPY of a release ships."""
    if not _git_available():
        pytest.skip("git not present in this environment")
    listed = subprocess.run(["git", "-C", str(_REPO), "ls-files", "-z"],
                            capture_output=True, text=True)
    if listed.returncode != 0:
        pytest.skip("not running from a git checkout")
    for rel in filter(None, listed.stdout.split("\0")):
        src = _REPO / rel
        if src.is_file():
            (dest / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest / rel)
    return dest


def _lint_layout(tree: _Path) -> subprocess.CompletedProcess:
    env = {"PATH": "/usr/bin:/bin:/usr/local/bin", "GIT_CEILING_DIRECTORIES": str(tree.parent)}
    return subprocess.run([sys.executable, "tests/lint_layout.py"], cwd=tree,
                          capture_output=True, text=True, env=env, timeout=120)


def test_the_layout_check_passes_on_a_checkout_without_git(tmp_path):
    """Until 0.15.7 the check asked `git check-ignore` only, so a release
    tarball reported `data/raw/`, which the map draws and git ignores, as
    drift, and `make verify` failed on it."""
    tree = _tracked_copy(tmp_path / "tree")
    assert not (tree / ".git").exists() and not (tree / "data" / "raw").exists()
    (tree / "runs" / "20261129-0100").mkdir(parents=True)
    result = _lint_layout(tree)
    assert result.returncode == 0, result.stdout + result.stderr


def test_without_git_an_undrawn_directory_still_fails(tmp_path):
    """Negative control: the fallback excuses what .gitignore ignores, not
    everything."""
    tree = _tracked_copy(tmp_path / "tree")
    (tree / "ananke" / "rogue").mkdir()
    (tree / "ananke" / "rogue" / "module.py").write_text("", encoding="utf-8")
    result = _lint_layout(tree)
    assert result.returncode == 1
    assert "'rogue' exists and the map does not mention it" in result.stdout


@pytest.mark.parametrize("rel,is_dir,expected", [
    ("data/raw", True, True),
    ("data/raw/certs/h1.json", False, True),
    ("data/aggregates/sectors.json", False, False),
    ("config/targets.yaml", False, True),
    ("config/targets.example.yaml", False, False),
    ("ananke/collectors/__pycache__/x.cpython-313.pyc", False, True),
    ("runs", True, True),
    ("tests/fixtures/runs", True, True),
    ("runs", False, False),
    ("dist/pkg.tar.gz", False, True),
])
def test_the_fallback_reads_gitignore_as_git_does(rel, is_dir, expected):
    import tests.lint_layout as lint
    text = (_REPO / ".gitignore").read_text(encoding="utf-8")
    assert lint.GitignoreFallback(text).ignores(rel, is_dir) is expected


def test_the_fallback_handles_negation_anchoring_and_double_star():
    import tests.lint_layout as lint
    rules = lint.GitignoreFallback("*.log\n!keep.log\n/build/\ndocs/**/draft\n")
    assert rules.ignores("a/b.log", False) and not rules.ignores("a/keep.log", False)
    assert rules.ignores("build", True) and not rules.ignores("src/build", True)
    assert rules.ignores("docs/x/y/draft", False) and rules.ignores("docs/draft", False)
