#!/usr/bin/env python3
"""Target selection from a public ranking, with the selection recorded.

A percentage without a stated denominator is decoration. This module produces
two artefacts from one run:

    config/targets.yaml            the working target list  [git-ignored]
    data/aggregates/
        selection_manifest.json    what was selected and how [committed]

The manifest carries the input file name, its SHA-256, the filters applied, the
classification rules that were in force, and per-sector counts. It carries no
domain names, so it can be committed and cited without publishing a target
list. A reader can therefore challenge the sampling without being handed the
sample.

Input: a Tranco-style CSV, `rank,domain`, one row per line. Downloading it is
deliberately not automated - the list is versioned and dated upstream, and
pinning a specific file by hash is the whole point.

Usage:
    python collectors/select_targets.py --ranking tranco_XXXX.csv --suffix .pl --top 5000
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import logging
import re
import sys
from collections import Counter
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))
from ananke.collectors.disclosure import assert_no_host_identifiers  # noqa: E402
from ananke.collectors.store import write_json_atomic  # noqa: E402

log = logging.getLogger("select_targets")
DEFAULT_RULES = REPO_ROOT / "config" / "classification.yaml"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_rules(path: Path) -> dict:
    doc = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    return doc.get("rules") or {}


def matching_rules(domain: str, rules: dict) -> list[tuple[str, str]]:
    """Return every (sector, rule) that matches, not just the winner.

    Substring matching on concatenated domain labels collides in ways that are
    invisible until counted. The Polish token `gaz` matches `gazeta`, so a
    newspaper lands in the energy sector and nobody notices, because first match
    wins and the loser leaves no trace. Collecting all matches makes the
    ambiguity countable, and the count goes into the manifest.
    """
    d = domain.lower()
    hits: list[tuple[str, str]] = []
    for sector, spec in rules.items():
        if any(str(x).lower() in d for x in (spec.get("exclude") or [])):
            continue
        for exact in spec.get("exact") or []:
            if d == str(exact).lower():
                hits.append((sector, f"{sector}.exact:{exact}"))
        for token in spec.get("contains") or []:
            if str(token).lower() in d:
                hits.append((sector, f"{sector}.contains:{token}"))
        for suffix in spec.get("suffix") or []:
            if d.endswith(str(suffix).lower()):
                hits.append((sector, f"{sector}.suffix:{suffix}"))
    return hits


def sector_count_ranges(domains, rules: dict) -> dict[str, dict[str, int]]:
    """Each sector's count at the two ends of every order of the sector rules (T21).

    First match wins, so a domain that matches rules of more than one sector
    goes to whichever sector comes first in the config. Put a sector last and
    it keeps only the domains no other sector matches; put it first and it also
    takes every contested domain it matches. Both ends are reachable for each
    sector, so the range is exact, and on a sector of 8 one contested domain
    moves the count by 12.5%.
    """
    sure: Counter[str] = Counter()
    contested: Counter[str] = Counter()
    for domain in domains:
        matched = {sector for sector, _rule in matching_rules(domain, rules)}
        if len(matched) == 1:
            sure[next(iter(matched))] += 1
        else:
            for sector in matched:
                contested[sector] += 1
    return {sector: {"min": sure[sector], "max": sure[sector] + contested[sector]}
            for sector in sorted(set(sure) | set(contested))}


def threshold_at_stake(ranges: dict[str, dict[str, int]], min_bucket: int) -> list[str]:
    """Sectors whose side of the minimum depends on the order of the rules."""
    return sorted(s for s, r in ranges.items() if r["min"] < min_bucket <= r["max"])


def classify(domain: str, rules: dict) -> tuple[str, str]:
    """Return (sector, rule_that_matched).

    First match wins, and the winning rule is recorded, so a disputed
    classification can be traced to the line that caused it rather than to a
    judgement call nobody wrote down. Rule order in the config is therefore
    load bearing; collisions are reported separately by the manifest.
    """
    hits = matching_rules(domain, rules)
    return hits[0] if hits else ("unclassified", "none")


def read_ranking(path: Path, suffix: str | None, top: int | None) -> list[tuple[int, str]]:
    rows: list[tuple[int, str]] = []
    with open(path, newline="", encoding="utf-8") as fh:
        for row in csv.reader(fh):
            if len(row) < 2:
                continue
            try:
                rank = int(row[0])
            except ValueError:
                continue  # header line
            domain = row[1].strip().lower()
            if top is not None and rank > top:
                continue
            if suffix and not domain.endswith(suffix.lower()):
                continue
            rows.append((rank, domain))
    return rows


def select(ranking: Path, rules_path: Path, suffix: str | None, top: int | None,
           min_bucket: int) -> tuple[dict[str, list[str]], dict]:
    rules = load_rules(rules_path)
    rows = read_ranking(ranking, suffix, top)

    sectors: dict[str, list[str]] = {}
    rule_hits: Counter[str] = Counter()
    collisions: Counter[str] = Counter()
    ambiguous = 0
    for _rank, domain in rows:
        hits = matching_rules(domain, rules)
        distinct_sectors = {s for s, _ in hits}
        if len(distinct_sectors) > 1:
            ambiguous += 1
            collisions[" | ".join(sorted({r for _, r in hits}))] += 1
        sector, rule = (hits[0] if hits else ("unclassified", "none"))
        rule_hits[rule] += 1
        if sector == "unclassified":
            continue
        sectors.setdefault(sector, []).append(domain)

    counts = {s: len(v) for s, v in sectors.items()}
    undersized = sorted(s for s, n in counts.items() if n < min_bucket)
    ranges = sector_count_ranges((domain for _rank, domain in rows), rules)

    manifest = {
        "generated_at": dt.datetime.now(dt.UTC).isoformat(),
        "provenance": "measured",
        "source": {
            "file_name": ranking.name,
            "file_sha256": sha256_file(ranking),
            "rows_in_scope": len(rows),
        },
        "filters": {"suffix": suffix, "top_rank": top},
        "classification": {
            "rules_file": rules_path.name,
            "rules_sha256": sha256_file(rules_path),
            "rule_hits": dict(rule_hits),
            "unclassified": rule_hits.get("none", 0),
            "ambiguous_domains": ambiguous,
            "rule_collisions": dict(collisions),
            "sector_count_ranges": ranges,
            "threshold_at_stake": threshold_at_stake(ranges, min_bucket),
            "ambiguity_note": (
                "Domains matched by rules from more than one sector. Resolved by "
                "config order, first match wins. Counted here rather than resolved "
                "silently: a collision is a defect in the ruleset, and a ruleset "
                "that hides its collisions produces a denominator nobody can audit."
            ),
        },
        "sector_counts": counts,
        "undersized_sectors": undersized,
        "min_bucket_size": min_bucket,
        "known_bias": (
            "Resolver-traffic rankings overrepresent consumer-facing web properties "
            "and underrepresent APIs, B2B services and machine-to-machine endpoints. "
            "Long confidentiality horizons concentrate in the underrepresented "
            "population, so this sampling systematically undercounts the highest-HNDL "
            "assets."
        ),
        "bias_provenance": "inference",
    }
    assert_no_host_identifiers(manifest)
    return sectors, manifest


DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
URL_RE = re.compile(r"https?://\S+")


class SeedError(ValueError):
    """A seed list that cannot become a selection as it stands."""


def _frame(frame_id: str, value) -> tuple[str, str | None]:
    """A frame's name and URL. A frame written as one string keeps its URL inline."""
    if isinstance(value, dict):
        name, url = str(value.get("name") or "").strip(), value.get("url")
    else:
        text = str(value or "")
        found = URL_RE.search(text)
        name, url = URL_RE.sub("", text).strip().rstrip(".").strip(), found.group(0) if found else None
    if not name:
        raise SeedError(f"frame {frame_id!r} has no name")
    return name, url


def load_seed(path: Path) -> dict:
    """Read and check a seed list: sectors of named entities, each from a frame.

    A seed names entities by hand from public registers instead of reading
    sectors off domain names. Everything that makes it a fair sample has to be
    checkable, so it is refused when a domain is malformed or appears twice, when
    a sector label is not a plain token, or when a sector cites a frame the file
    does not define.
    """
    from ananke.collectors.sources import SectorLabelError, validate_sector

    doc = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    frames = {}
    for frame_id, value in (doc.get("frames") or {}).items():
        frames[str(frame_id)] = _frame(str(frame_id), value)
    sectors: dict[str, dict] = {}
    seen: dict[str, str] = {}
    problems: list[str] = []
    for label, block in (doc.get("sectors") or {}).items():
        try:
            sector = validate_sector(str(label))
        except SectorLabelError as exc:
            problems.append(str(exc))
            continue
        block = block or {}
        cited = [str(f) for f in block.get("frames") or []]
        if not cited:
            problems.append(f"{sector}: no frame cited")
        problems += [f"{sector}: frame {f!r} is not defined" for f in cited if f not in frames]
        names = []
        for domain in (block.get("entities") or {}):
            name = str(domain).strip().lower()
            if not DOMAIN_RE.match(name):
                problems.append(f"{sector}: {domain!r} is not a domain name")
                continue
            if name in seen:
                problems.append(f"{name} is listed under {seen[name]} and {sector}")
                continue
            seen[name] = sector
            names.append(name)
        sectors[sector] = {"frames": cited, "domains": sorted(names)}
    if not sectors:
        problems.append("no sectors")
    if problems:
        raise SeedError("; ".join(problems))
    return {"built": doc.get("built"), "min_bucket": doc.get("min_bucket"),
            "frames": frames, "sectors": sectors}


def select_from_seed(seed_path: Path, min_bucket: int) -> tuple[dict[str, list[str]], dict]:
    """Targets and a manifest from a seed list. The manifest names no domain.

    Sector membership here comes from the frame an entity was taken from, so no
    rule order can move a count: the range of every sector is its count.
    """
    seed = load_seed(seed_path)
    if seed["min_bucket"] is not None and int(seed["min_bucket"]) != min_bucket:
        raise SeedError(f"the seed asks for a minimum of {seed['min_bucket']} and the "
                        f"command for {min_bucket}; make them agree")
    sectors = {s: b["domains"] for s, b in seed["sectors"].items() if b["domains"]}
    counts = {s: len(v) for s, v in sectors.items()}
    used = sorted({f for b in seed["sectors"].values() for f in b["frames"]})
    citing = {f: sorted(s for s, b in seed["sectors"].items() if f in b["frames"]) for f in used}
    manifest = {
        "generated_at": dt.datetime.now(dt.UTC).isoformat(),
        "provenance": "reported",
        "source": {
            "kind": "seed",
            "file_name": Path(seed_path).name,
            "file_sha256": sha256_file(seed_path),
            "built": seed["built"],
            "entities": sum(counts.values()),
            "frames": {f: {"name": seed["frames"][f][0], "sectors": citing[f]} for f in used},
        },
        "filters": None,
        "classification": {
            "method": "seed",
            "note": ("Each entity was taken from a public register or a named group of "
                     "operators, the frame its sector cites. No rule reads the domain "
                     "name, so rule order moves nothing."),
            "sector_count_ranges": {s: {"min": n, "max": n} for s, n in counts.items()},
            "threshold_at_stake": [],
        },
        "sector_counts": counts,
        "undersized_sectors": sorted(s for s, n in counts.items() if n < min_bucket),
        "min_bucket_size": min_bucket,
        "known_bias": (
            "Chosen by hand from registers, so the sample leans to the largest and best "
            "known entities of each sector, which are the ones most likely to run their "
            "certificates with care. A sector count describes those entities, not the "
            "sector's long tail. One domain stands for each entity, so a subsidiary or "
            "service on another domain is not seen."
        ),
        "bias_provenance": "inference",
    }
    assert_no_host_identifiers(manifest)
    return sectors, manifest


def add_ranges(manifest_path: Path, targets_path: Path, rules_path: Path) -> dict:
    """Write rule-order ranges into a manifest that predates them.

    The selected domains are enough: a domain no sector matched cannot move
    into a sector under any order, so the ranges from the target list equal the
    ranges from the whole ranking. The manifest is changed only when the rules
    file is the one it pins and the target list holds the counts it records.
    """
    manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    cls = manifest["classification"]
    if cls.get("method") == "seed":
        # A seed sets each sector by its frame: the ranges were written with the
        # manifest and equal the counts. Nothing to add.
        return manifest
    if sha256_file(rules_path) != cls.get("rules_sha256"):
        raise ValueError(f"{rules_path.name} is not the rules file the manifest pins")
    doc = yaml.safe_load(Path(targets_path).read_text(encoding="utf-8")) or {}
    sectors = doc.get("sectors") or {}
    counts = {s: len(v or []) for s, v in sectors.items()}
    if counts != manifest.get("sector_counts"):
        raise ValueError(f"{targets_path.name} holds {counts}, the manifest records "
                         f"{manifest.get('sector_counts')}")
    rules = load_rules(rules_path)
    ranges = sector_count_ranges((d for hosts in sectors.values() for d in hosts or []), rules)
    cls["sector_count_ranges"] = ranges
    cls["threshold_at_stake"] = threshold_at_stake(ranges, int(manifest["min_bucket_size"]))
    cls["ranges_added_at"] = dt.datetime.now(dt.UTC).isoformat()
    assert_no_host_identifiers(manifest)
    write_json_atomic(manifest_path, manifest)
    return manifest


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Build a target list from a public ranking")
    p.add_argument("--ranking", type=Path, help="Tranco-style rank,domain CSV")
    p.add_argument("--seed", type=Path, metavar="SEED",
                   help="build targets and manifest from a seed list of named entities "
                        "instead of a ranking (docs/FIELD-RUN.md)")
    p.add_argument("--ranges-from", type=Path, metavar="TARGETS",
                   help="add rule-order ranges to the existing manifest from this target "
                        "list, without a ranking; changes nothing else")
    p.add_argument("--rules", type=Path, default=DEFAULT_RULES)
    p.add_argument("--suffix", default=None, help="restrict to a ccTLD, e.g. .pl")
    p.add_argument("--top", type=int, default=None, help="highest rank to consider")
    p.add_argument("--min-bucket", type=int, default=5)
    p.add_argument("--targets-out", type=Path, default=REPO_ROOT / "config" / "targets.yaml")
    p.add_argument("--manifest-out", type=Path,
                   default=REPO_ROOT / "data" / "aggregates" / "selection_manifest.json")
    p.add_argument("--force", action="store_true", help="overwrite an existing targets file")
    args = p.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(levelname)-7s %(message)s")

    if args.ranges_from is not None:
        if not args.ranges_from.is_file() or not args.manifest_out.is_file():
            log.error("--ranges-from needs %s and %s", args.ranges_from, args.manifest_out)
            return 2
        try:
            manifest = add_ranges(args.manifest_out, args.ranges_from, args.rules)
        except ValueError as exc:
            log.error("%s", exc)
            return 3
        for sector, r in manifest["classification"]["sector_count_ranges"].items():
            log.info("  %-14s %3d-%d", sector, r["min"], r["max"])
        log.info("manifest: %s", args.manifest_out)
        return 0
    if args.seed is not None:
        if args.ranking is not None:
            p.error("--seed and --ranking are two ways to select; give one")
        return _main_seed(args)
    if args.ranking is None:
        p.error("--ranking is required unless --seed or --ranges-from is given")
    if not args.ranking.exists():
        log.error("ranking file not found: %s", args.ranking)
        return 2
    if args.targets_out.exists() and not args.force:
        log.error("%s exists; pass --force to overwrite", args.targets_out)
        return 3

    sectors, manifest = select(args.ranking, args.rules, args.suffix, args.top, args.min_bucket)

    args.targets_out.write_text(
        "# Generated by collectors/select_targets.py. Git-ignored by design.\n"
        f"# source: {manifest['source']['file_name']} "
        f"sha256={manifest['source']['file_sha256'][:16]}...\n"
        + yaml.safe_dump({"sectors": {k: sorted(v) for k, v in sorted(sectors.items())}},
                         sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )
    write_json_atomic(args.manifest_out, manifest)

    log.info("targets: %s", args.targets_out)
    log.info("manifest: %s", args.manifest_out)
    for sector, n in sorted(manifest["sector_counts"].items(), key=lambda kv: -kv[1]):
        flag = "  (below min_bucket, will be suppressed at aggregation)" \
            if sector in manifest["undersized_sectors"] else ""
        log.info("  %-14s %5d%s", sector, n, flag)
    log.info("unclassified: %d of %d rows in scope",
             manifest["classification"]["unclassified"], manifest["source"]["rows_in_scope"])
    if manifest["classification"]["ambiguous_domains"]:
        log.warning("%d domain(s) matched rules from more than one sector; "
                    "resolved by config order",
                    manifest["classification"]["ambiguous_domains"])
        for rule_set, n in sorted(manifest["classification"]["rule_collisions"].items(),
                                  key=lambda kv: -kv[1]):
            log.warning("  %-60s %d", rule_set, n)
    at_stake = manifest["classification"]["threshold_at_stake"]
    if at_stake:
        log.warning("on the minimum of %d depending on rule order: %s",
                    manifest["min_bucket_size"], ", ".join(at_stake))
    return 0


def _main_seed(args) -> int:
    if not args.seed.is_file():
        log.error("seed file not found: %s", args.seed)
        return 2
    if args.targets_out.exists() and not args.force:
        log.error("%s exists; pass --force to overwrite", args.targets_out)
        return 3
    try:
        sectors, manifest = select_from_seed(args.seed, args.min_bucket)
    except SeedError as exc:
        log.error("seed refused: %s", exc)
        return 3
    args.targets_out.write_text(
        "# Generated by collectors/select_targets.py from a seed list. Git-ignored by design.\n"
        f"# source: {manifest['source']['file_name']} "
        f"sha256={manifest['source']['file_sha256'][:16]}...\n"
        + yaml.safe_dump({"sectors": {k: sorted(v) for k, v in sorted(sectors.items())}},
                         sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )
    write_json_atomic(args.manifest_out, manifest)
    log.info("targets: %s", args.targets_out)
    log.info("manifest: %s", args.manifest_out)
    for sector, n in sorted(manifest["sector_counts"].items(), key=lambda kv: -kv[1]):
        flag = "  (below min_bucket, will be suppressed at aggregation)" \
            if sector in manifest["undersized_sectors"] else ""
        log.info("  %-24s %5d%s", sector, n, flag)
    log.info("%d entities from %d frames", manifest["source"]["entities"],
             len(manifest["source"]["frames"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
