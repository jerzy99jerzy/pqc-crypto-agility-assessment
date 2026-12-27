#!/usr/bin/env python3
"""Build the assessment report from committed aggregates.

The markdown report reads data/aggregates/ only. The HTML format makes one
further read: `_validity_pairs` takes not_before/not_after date pairs from the
raw store for the horizon chart, which the renderer embeds for a first-party
estate only (docs/THREAT-MODEL.md, A7 and boundary B6). Until 0.15.2 this
docstring said the module had no access to the raw store by construction,
which stopped being true when the chart shipped in 0.11.0.

Before writing, the rendered output is scanned for anything resembling a
hostname. Hosts declared in config/reference_hosts.yaml are permitted, since
naming a positive control is part of the method. Anything else fails the build.

Usage:
    pqc-report
    pqc-report --out docs/report.md
    pqc-report --format html
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import logging
import re
import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))
from ananke.collectors.disclosure import DisclosureViolation, scan_text  # noqa: E402
from ananke.reporting.limitations import LIMITATIONS  # noqa: E402

log = logging.getLogger("build_report")
AGG_DIR = REPO_ROOT / "data" / "aggregates"

# How certain each figure is, said once at the top and then in the sentence
# that carries the figure. Until 0.16.0 the report opened with a legend of
# bracketed labels and put one in the heading of each data section; the client
# had to decode them. The provenance field in the underlying records is
# unchanged.
READING = (
    "Counts in this report are read from certificates, handshakes, logs or "
    "exports. Where a figure is derived, assumed, or supplied by the party the "
    "report is for, the sentence that carries it says so, and the underlying "
    "record keeps the same distinction in its `provenance` field."
)

# One phrase per provenance value, for the places where a value from a record
# is printed next to a figure.
_PROVENANCE_PHRASE = {
    "measured": "read from the source",
    "reported": "as reported by the party the report is for",
    "inference": "inferred, not observed",
    "assumption": "an assumption, not observed",
    "speculation": "unresolved",
    "unknown": "not verified",
}


def provenance_phrase(value: object) -> str:
    """Plain words for one provenance value; an unrecognised value is quoted."""
    return _PROVENANCE_PHRASE.get(str(value), f"provenance `{value}`")


# Where a capability threshold comes from, by the provenance its entry in
# config/pqc_capability.yaml carries.
_THRESHOLD_PHRASE = {
    "measured": "upstream release notes, linked in the config",
    "not_applicable": "none: vendored per product, no comparable version",
    "unknown": "not verified",
}


def threshold_phrase(value: object) -> str:
    return _THRESHOLD_PHRASE.get(str(value)) or provenance_phrase(value)


# Rendered from the shared list, so the report cannot keep a limitation the
# README has retired. See ananke/reporting/limitations.py for the defect.
NOT_TOLD = "\n".join(f"- {sentence}" for _, sentence in LIMITATIONS)


def load(name: str) -> dict | None:
    path = AGG_DIR / name
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def reference_hosts() -> set[str]:
    path = REPO_ROOT / "config" / "reference_hosts.yaml"
    if not path.exists():
        return set()
    doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    out: set[str] = set()
    for category in ("self", "reference"):
        for host in doc.get(category) or []:
            out.add(str(host).strip().lower())
    return out


def _count_or_absent(agg: dict, key: str) -> str:
    """A count from the aggregate, or "not recorded" when an older one lacks it."""
    value = agg.get(key)
    return str(value) if isinstance(value, int) else "not recorded"


def _pct(part: int, whole: int) -> str:
    return f"{(100.0 * part / whole):.0f}%" if whole else "n/a"


def _section_selection_seed(manifest: dict) -> str:
    """Section 1 for a selection built from a seed list of named entities."""
    src = manifest["source"]
    lines = [
        "## 1. Selection and denominator",
        "",
        f"Seed list `{src['file_name']}`, SHA-256 `{src['file_sha256'][:16]}...`, built "
        f"{src.get('built') or 'on an unrecorded date'}: {src['entities']} entities, one "
        "domain each. Each sector cites the frame its entities were taken from, a public "
        "register or a named group of operators; no rule reads the domain name, so rule "
        "order moves no count. The list itself stays out of the repository.",
        "",
        "| Frame | Sectors citing it |",
        "|---|---|",
    ]
    # Frames follow the sector table below: a reader finds a sector's frame
    # where the sector stands, not under an identifier the report never shows.
    counts = manifest["sector_counts"]
    order = sorted(counts, key=lambda s: (-counts[s], s))
    rank = {s: i for i, s in enumerate(order)}

    def place(sector: str) -> int:
        return rank.get(sector, len(rank))

    frames = sorted(src.get("frames", {}).values(), key=lambda f: (
        min((place(s) for s in f.get("sectors") or []), default=len(rank)), f["name"]))
    for frame in frames:
        cited = sorted(frame.get("sectors") or [], key=place)
        lines.append(f"| {frame['name']} | {', '.join(cited)} |")
    lines += ["", "| Sector | Selected |", "|---|---:|"]
    undersized = manifest.get("undersized_sectors", [])
    for sector in order:
        flag = " (below minimum bucket, suppressed downstream)" if sector in undersized else ""
        lines.append(f"| {sector}{flag} | {counts[sector]} |")
    lines += [
        "",
        f"Minimum bucket size: {manifest['min_bucket_size']}. "
        f"Known bias: {manifest.get('known_bias', '')}",
        "",
    ]
    return "\n".join(lines)


def section_selection(manifest: dict | None) -> str:
    if not manifest:
        return (
            "## 1. Selection and denominator\n\n"
            "**No selection manifest present.** No population figure is reported in "
            "this run, because a percentage without a stated denominator is not a "
            "finding. Run `pqc-select` against a pinned public ranking to "
            "generate one.\n"
        )
    src, cls = manifest["source"], manifest["classification"]
    if src.get("kind") == "seed":
        return _section_selection_seed(manifest)
    lines = [
        "## 1. Selection and denominator",
        "",
        f"Source ranking `{src['file_name']}`, SHA-256 `{src['file_sha256'][:16]}...`: "
        f"{src['rows_in_scope']} rows in scope after filters "
        f"`{manifest['filters']}`.",
        "",
        "Sectors come from keyword rules matched against each domain name, in "
        f"ruleset `{cls['rules_file']}` (SHA-256 `{cls['rules_sha256'][:16]}...`). "
        "The organisation behind a domain is not looked up, so a sector is a "
        f"reading of the name. Unclassified: {cls['unclassified']} rows.",
        "",
    ]
    ranges = cls.get("sector_count_ranges")
    lines += (["| Sector | Selected | Across rule orders |", "|---|---:|---:|"] if ranges
              else ["| Sector | Selected |", "|---|---:|"])
    for sector, n in sorted(manifest["sector_counts"].items(), key=lambda kv: -kv[1]):
        flag = " (below minimum bucket, suppressed downstream)" \
            if sector in manifest.get("undersized_sectors", []) else ""
        span = ""
        if ranges:
            r = ranges.get(sector, {"min": n, "max": n})
            span = f" | {r['min']}" + (f"-{r['max']}" if r["max"] != r["min"] else "")
        lines.append(f"| {sector}{flag} | {n}{span} |")
    if ranges:
        at_stake = cls.get("threshold_at_stake") or []
        lines += ["", "Across rule orders: the sector's count when its rules come last "
                  "and when they come first, since the first matching rule wins. "
                  + (f"On the minimum depending on the order: {', '.join(at_stake)}."
                     if at_stake else "No sector crosses the minimum in either order.")]
    else:
        lines += ["", "This manifest predates 0.18.0 and records no count range "
                  "across rule orders (T21)."]
    ambiguous = cls.get("ambiguous_domains", 0)
    if ambiguous:
        lines += [
            "",
            f"**Classification ambiguity.** {ambiguous} domain(s) matched "
            "rules from more than one sector and were resolved by config order. "
            "Colliding rule sets, with counts:",
            "",
        ]
        for rule_set, n in sorted(cls.get("rule_collisions", {}).items(), key=lambda kv: -kv[1]):
            lines.append(f"- `{rule_set}` : {n}")
    lines += ["", f"**Known sampling bias** "
              f"({provenance_phrase(manifest.get('bias_provenance', 'inference'))}): "
              f"{manifest['known_bias']}", ""]
    return "\n".join(lines)


_THRESHOLD_SOURCE = {
    "selection_manifest": "the value the selection manifest recorded",
    "first_party_estate": "a first-party estate, where suppression protects nobody",
    "argument": "set on the command line, no selection manifest present",
    "default": "the default, no selection manifest present",
}


def threshold_sentence(policy: dict) -> str:
    """One sentence naming the threshold, what it counts, and where it came from.

    An aggregate written before 0.15.5 carries no `min_bucket_counts`; those
    counted hosts observed, and the sentence says so rather than implying the
    newer rule.
    """
    counts = ("hosts with a certificate"
              if policy.get("min_bucket_counts") == "hosts_with_certificate"
              else "hosts observed")
    source = policy.get("threshold_source")
    if source == "override":
        origin = (f"an override of the selection manifest's "
                  f"{policy.get('selection_min_bucket')}, reason recorded: "
                  f"{policy.get('override_reason')}")
    else:
        origin = _THRESHOLD_SOURCE.get(str(source), "source not recorded")
    suppressed = ", ".join(policy.get("suppressed_sectors") or []) or "none"
    return (f"Disclosure policy: {policy.get('granularity')} granularity, minimum "
            f"bucket {policy.get('min_bucket_size')} counted on {counts}, from "
            f"{origin}. Suppressed: {suppressed}.")


_SECTORS_BASIS = {
    "measured": "Every figure in this section is counted from the leaf "
                "certificates collected for each host.",
    "reported": "Every figure in this section is counted from the certificates "
                "the operator supplied. That they are the whole estate is the "
                "operator's statement, and the cross-check against public CT is "
                "the test of it.",
}


def section_measured(sectors: dict | None) -> str:
    if not sectors:
        return "## 2. Certificate dimensions\n\nNo passive aggregate present.\n"
    policy = sectors.get("disclosure_policy", {})
    provenance = str(sectors.get("provenance", "measured"))
    basis = _SECTORS_BASIS.get(
        provenance, f"Provenance of the set: {provenance_phrase(provenance)}.")
    lines = [
        "## 2. Certificate dimensions",
        "",
        f"Modality: {sectors.get('modality')}. Generated {sectors.get('generated_at')}. "
        + basis,
        "",
    ]
    if not sectors.get("sectors"):
        lines += [
            "No sector cleared the minimum bucket, so nothing is published at "
            "sector level.",
            "",
            threshold_sentence(policy),
            "",
            f"_{sectors.get('caveat', '')}_",
            "",
        ]
        return "\n".join(lines)
    lines += [
        "| Sector | Hosts | With cert | Without cert | Not collected "
        "| Quantum-vulnerable key | Valid beyond 2030 | PQC indicators |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for sector, agg in sorted(sectors["sectors"].items()):
        n = agg["hosts_with_certificate"]
        vuln = agg["quantum_vulnerable_key"].get("True", 0)
        beyond_counts = agg.get("valid_beyond_milestone",
                                 agg.get("valid_beyond_2030_milestone", {}))
        beyond = beyond_counts.get("True", 0)
        lines.append(
            f"| {sector} | {agg['hosts_observed']} | {n} "
            f"| {_count_or_absent(agg, 'hosts_without_certificate')} "
            f"| {_count_or_absent(agg, 'hosts_not_collected')} "
            f"| {vuln} ({_pct(vuln, n)}) "
            f"| {beyond} ({_pct(beyond, n)}) | {agg['pqc_indicators_observed']} |"
        )
    lines += [
        "",
        "Without cert: the source answered and holds no current certificate for "
        "the host. Not collected: the source did not answer, or none of the "
        "certificates it named could be read, which says nothing about the host. "
        "An aggregate written before 0.17.0 kept the two in one number, and the "
        "columns read \"not recorded\".",
    ]
    on_www = {s: a["hosts_measured_on_www"] for s, a in sorted(sectors["sectors"].items())
              if isinstance(a.get("hosts_measured_on_www"), int) and a["hosts_measured_on_www"]}
    if on_www:
        listed = ", ".join(f"{s} {n}" for s, n in on_www.items())
        lines += [
            "",
            f"{sum(on_www.values())} hosts with a certificate were read on the www name, "
            f"because the name in the target list had no current certificate: {listed}. From "
            "0.20.0 the collector asks for www.<name> whenever the name has no current "
            "certificate, unless it runs with `--no-www-fallback`.",
        ]
    lines += [
        "",
        threshold_sentence(policy),
        "",
        "Key algorithm distribution:",
        "",
    ]
    for sector, agg in sorted(sectors["sectors"].items()):
        dist = ", ".join(f"{k}: {v}" for k, v in sorted(agg["key_algorithms"].items()))
        lines.append(f"- **{sector}**: {dist}")
    lines += ["", f"_{sectors.get('caveat', '')}_", ""]
    return "\n".join(lines)


def section_scores(scores: dict | None) -> str:
    if not scores:
        return "## 3. HNDL exposure\n\nNo scoring output present.\n"
    params = scores.get("model_parameters", {})
    lines = [
        "## 3. HNDL exposure",
        "",
        "The score combines certificate dimensions with one assumption set in "
        "configuration, the sector confidentiality horizon, so every score here "
        "is derived and moves when the horizon does.",
        "",
        f"Model version {scores.get('model_version')}. Horizon pressure cap "
        f"{params.get('horizon_pressure_cap_years')}y "
        f"({params.get('horizon_pressure_cap_mode')}).",
        "",
        "| Sector | n | Exposure beyond milestone | Mean score | Bands |",
        "|---|---:|---:|---:|---|",
    ]
    ranked = sorted(scores["sectors"].items(), key=lambda kv: -kv[1]["score_mean"])
    for sector, agg in ranked:
        bands = ", ".join(f"{k}: {v}" for k, v in sorted(agg["band_distribution"].items()))
        lines.append(
            f"| {sector} | {agg['n']} | {agg['exposure_years_beyond_milestone']}y "
            f"| {agg['score_mean']} | {bands} |"
        )
    lines += [""]
    issues = scores.get("config_issues") or []
    if issues:
        lines.append("Model configuration notes, reproduced rather than hidden:")
        lines.append("")
        for issue in issues:
            lines.append(f"- **{issue['severity']}**: {issue['message']}")
        lines.append("")
    return "\n".join(lines)


def section_active(active: dict | None) -> str:
    if not active:
        return (
            "## 4. Active PQC demonstration\n\n"
            "No handshake output present. Requires OpenSSL 3.5 or later and hosts "
            "declared in `config/reference_hosts.yaml`.\n"
        )
    env = active.get("environment", {})
    lines = [
        "## 4. Active PQC demonstration",
        "",
        "One handshake per allowlisted host, each row read from its transcript.",
        "",
        f"Client: OpenSSL {env.get('openssl_version')}. "
        f"{active.get('scope_statement', '')}",
        "",
        "| Target | Category | Negotiated group | Hybrid | HRR inferred |",
        "|---|---|---|---|---|",
    ]
    for r in active.get("results", []):
        lines.append(
            f"| {r['host']} | {r.get('allowlist_category')} | "
            f"{r.get('negotiated_group') or 'none'} | "
            f"{'yes' if r.get('pqc_hybrid_negotiated') else 'no'} | "
            f"{'yes' if r.get('hello_retry_request_inferred') else 'no'} |"
        )
    lines += [
        "",
        "HelloRetryRequest is inferred from the client sending its ClientHello "
        "twice, and the record carries that column with provenance `inference`.",
        "",
    ]
    return "\n".join(lines)


def section_capability(cap: dict | None) -> str:
    if not cap:
        return (
            "## 5. Endpoint crypto capability\n\n"
            "No capability analysis present. Run `pqc-capability --inventory` "
            "against a software inventory export to answer the question that "
            "gates the plan: on how many hosts is the crypto stack capable of a "
            "hybrid key exchange at all.\n"
        )
    totals = cap["totals"]
    lines = [
        "## 5. Endpoint crypto capability",
        "",
        f"Export `{cap['source_file']}`: {totals['rows_in_export']} rows, "
        f"{totals['rows_matched_to_a_crypto_library']} matched a crypto library, "
        f"{totals['distinct_devices_in_export']} distinct devices, counted from the "
        "export. Each verdict compares a library version with a threshold from "
        "`config/pqc_capability.yaml`, and the Threshold column says where that "
        "threshold comes from.",
        "",
        "| Library | Version | Verdict | Reason | Threshold | Rows | Devices |",
        "|---|---|---|---|---|---:|---:|",
    ]
    for f in cap["findings"]:
        lines.append(
            f"| {f['library']} | {f['version']} | {f['verdict']} | {f['reason']} "
            f"| {threshold_phrase(f['threshold_provenance'])} | {f['rows']} "
            f"| {f['devices']} |"
        )
    lines += [
        "",
        f"By row: {cap['verdict_summary_by_row']}.",
        "",
        f"_{cap['caveat']}_",
        "",
        f"_{cap['unknown_note']}_",
        "",
    ]
    return "\n".join(lines)


_CADENCE_HEADS = ("Ahead", "Last minute", "Lapsed", "No reissuance")
_CADENCE_KEYS = ("ahead", "last_minute", "lapsed", "no_reissuance")


def section_cadence(sectors: dict | None) -> str:
    """Issuance cadence per sector (T31), from the aggregate's cadence block."""
    head = "### Issuance cadence\n\n"
    block = (sectors or {}).get("cadence")
    if not block:
        return (head + "The aggregate predates 0.18.0 and holds no cadence counts. "
                "The next collection run records them.\n")
    definition = block.get("definition") or {}
    if definition.get("method") != "coverage":
        return (head + "The aggregate was written before 0.20.0, when cadence was "
                "measured as the interval between issuances, and several certificates "
                "naming one host read as renewals days apart. Its cadence counts are "
                "not printed. `pqc-collect --aggregate-only` recomputes them from the "
                "history the store already holds.\n")
    def rule(key: str) -> object:
        value = definition.get(key)
        return f"{value:g}" if isinstance(value, int | float) else value

    lines = [
        head + "Each name with an issuance history is put in one class by how its "
        f"certificates were renewed over the {definition.get('window_days')} days before "
        "it was collected. The tool reads coverage, the days on which at least one "
        "certificate naming the name was valid, and a renewal is a certificate that "
        "runs past every earlier one. Its headroom is the number of days the earlier "
        "coverage still had to run when it started, negative after a gap. A renewal "
        f"is late when it starts with less than {rule('late_max_days')} days left and "
        f"less than {rule('late_max_share')} of the lifetime of the certificate it "
        "takes over from. Ahead: no renewal was late. Last minute: at least one was. "
        "Lapsed: renewed, with a gap of at least "
        f"{rule('lapse_min_days')} day in coverage. No reissuance: no renewal "
        "inside the window, which a stagnant name, a new one and one that left public "
        "CAs share.",
        "",
    ]
    published = block.get("sectors") or {}
    if published:
        lines += ["| Sector | Names | " + " | ".join(_CADENCE_HEADS)
                  + " | Least headroom, median (days) | Lapsed since the last cut "
                  "| With parallel certificates |",
                  "|---|---:|" + "---:|" * (len(_CADENCE_HEADS) + 3)]
        for sector, v in sorted(published.items()):
            classes = v.get("classes") or {}
            cells = " | ".join(str(classes.get(k, 0)) for k in _CADENCE_KEYS)
            median = v.get("median_least_headroom_days")
            lines.append(f"| {sector} | {v['names_in_scope']} | {cells} "
                         f"| {median if median is not None else 'none'} "
                         f"| {v.get('names_lapsed_since_last_step', 0)} "
                         f"| {v.get('names_with_parallel_certificates', 0)} |")
        lines.append("")
    else:
        lines += ["No sector has enough names with an issuance history to publish.", ""]
    steps = ", ".join(block.get("last_ceiling_step") or []) or "none"
    suppressed = ", ".join(block.get("suppressed_sectors") or []) or "none"
    lines += [
        f"A sector is published when at least {block.get('min_bucket_size')} names have a "
        f"history. Suppressed on that count: {suppressed}. Least headroom is the closest "
        "a renewal in the window let each renewed name come to expiry, and the column "
        "gives its median. Lapsed since the last cut counts renewed names whose gap "
        f"began on or after the last ceiling cut ({steps}). Parallel certificates are "
        "ones that ended inside coverage another certificate already gave: several "
        "servers, a CDN or a provider naming the same host. Coverage takes any of them "
        "as covering the name, so a gap in one of several streams does not show, and "
        "the lapses are a lower bound. A certificate in the log shows that it was "
        "issued, not that it was deployed, and a provider that renews for its "
        "customers shows its own automation (`docs/ROTATION-CADENCE.md`).",
        "",
    ]
    return "\n".join(lines)


def build() -> str:
    sectors = load("sectors.json")
    scores = load("hndl_sector_scores.json")
    manifest = load("selection_manifest.json")
    active = load("handshake_demo.json")
    capability = load("pqc_capability.json")

    parts = [
        "# PQC Crypto-Agility Assessment: Report",
        "",
        f"Generated {dt.datetime.now(dt.UTC).date().isoformat()} from committed "
        "aggregates. Host-level data was not read for this report.",
        "",
        READING,
        "",
        section_selection(manifest),
        section_measured(sectors),
        section_cadence(sectors),
        section_scores(scores),
        section_active(active),
        section_capability(capability),
        "## 6. What this assessment does not tell you",
        "",
        NOT_TOLD,
        "",
        "## 7. Scope",
        "",
        "Third-party estate: public Certificate Transparency data only, no active "
        "traffic. Active handshakes: operator-owned infrastructure and declared "
        "public reference implementations only, enforced by allowlist in code. "
        "Aggregation by sector with a minimum bucket size. No organisation is named "
        "next to a vulnerability finding.",
        "",
    ]
    return "\n".join(parts)


_ACTIVE_BLOCK_RE = re.compile(r"<(script|style)\b[^>]*>.*?</\1>",
                              re.IGNORECASE | re.DOTALL)
_JSON_STRING_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')


def _strip_active_blocks(html_text: str) -> str:
    """Remove <script> and <style> bodies before the prose scan."""
    return _ACTIVE_BLOCK_RE.sub(" ", html_text)


def _scan_embedded_data(html_text: str) -> list[str]:
    """Walk every string literal inside script blocks through the host scan.

    The code around the data is repository-reviewed; the data is not, so the
    data gets the guard.
    """
    from ananke.collectors.disclosure import (
        HOSTNAME_RE,
        IPV4_RE,
        _is_allowed,
        find_fingerprints,
    )
    found: list[str] = []
    for m in _ACTIVE_BLOCK_RE.finditer(html_text):
        body = m.group(0)
        for lit in _JSON_STRING_RE.findall(body):
            for token in HOSTNAME_RE.findall(lit) + IPV4_RE.findall(lit):
                if not _is_allowed(token):
                    found.append(token)
            found += find_fingerprints(lit)
    return found


def _validity_pairs() -> list[dict]:
    """Date pairs for the horizon chart, read from the raw store.

    The only fields extracted are not_before and not_after. This is the one
    place the HTML path touches the store, it is identity-free by
    construction, and the rendered output still passes the guard afterwards.
    """
    try:
        from ananke.collectors.passive_cert import RAW_DIR
        from ananke.collectors.store import HostStore
        pairs = []
        for rec in HostStore(RAW_DIR).iter_records():
            for cert in rec.get("certificates", []):
                if cert.get("parse_error"):
                    continue
                nb, na = cert.get("not_before"), cert.get("not_after")
                if nb and na:
                    pairs.append({"nb": str(nb)[:10], "na": str(na)[:10]})
        return pairs
    except Exception:
        return []


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Build the assessment report")
    p.add_argument("--out", type=Path, default=None)
    p.add_argument("--format", choices=["md", "html"], default="md")
    p.add_argument("--print", action="store_true", help="write to stdout as well")
    args = p.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(levelname)-7s %(message)s")

    if args.format == "html":
        from ananke.reporting.html_report import render_html
        sectors = load("sectors.json")
        if sectors is None:
            log.error("no aggregates present; run collection and aggregation first")
            return 2
        text = render_html(sectors, load("hndl_sector_scores.json"), _validity_pairs())
        default_out = REPO_ROOT / "docs" / "report.html"
    else:
        text = build()
        default_out = REPO_ROOT / "docs" / "report.md"

    # One gate for both formats, applied to what is actually document content.
    # Markdown strips code fences. HTML strips <script> and <style> the same
    # way - JavaScript is full of host-shaped tokens (ms.value, Date.UTC) that
    # are code, not content - and then scans the scripts' embedded DATA
    # separately: every JSON string literal inside them is walked, so a host
    # identifier smuggled into the chart payload still fails while the code
    # around it does not. Code is reviewable in the repository; data changes
    # per engagement, which is exactly why data gets the stricter path.
    if args.format == "html":
        stripped = _strip_active_blocks(text)
        suspicious = scan_text(stripped, extra_allowed=reference_hosts(),
                               strip_code=False)
        suspicious += _scan_embedded_data(text)
    else:
        suspicious = scan_text(text, extra_allowed=reference_hosts(),
                               strip_code=True)
    if suspicious:
        raise DisclosureViolation(
            "report contains host-like tokens that are not declared reference hosts: "
            f"{sorted(set(suspicious))}"
        )

    out = args.out or default_out
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    log.info("report written: %s (%d bytes)", out, len(text))
    if args.print:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
