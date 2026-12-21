"""Count crt.sh failures by class, from a collection run's log and the raw store (T24).

The 2026-08-06 run failed for eight sectors of nine, and nobody can say why,
because the run was not logged. Since then every pass runs under `tee`. This
module reads those logs and the store the passes wrote, and prints counts:
how many requests were retried and for what, how far up the retry ladder each
host had to climb, and what the hosts that stayed uncollected failed on.

Every count is a number of requests or hosts. The log and the store name hosts;
nothing this module prints does, and the result passes the same host-identifier
check as an aggregate before it is shown.

    pqc-runlog runs/20261222-0900/collect-*.log
    pqc-runlog runs/20261222-0900/collect-*.log --format json
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import sys
from collections import Counter
from pathlib import Path

try:
    from ananke.collectors.disclosure import assert_no_host_identifiers
    from ananke.collectors.store import NOT_COLLECTED, HostStore, collection_status
except ImportError:  # pragma: no cover
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from ananke.collectors.disclosure import assert_no_host_identifiers
    from ananke.collectors.store import NOT_COLLECTED, HostStore, collection_status

log = logging.getLogger(__name__)

REPO_ROOT = Path(__file__).resolve().parents[2]
RAW_DIR = REPO_ROOT / "data" / "raw" / "certs"

RETRY_RE = re.compile(r"crt\.sh retry (\d+)/(\d+) in [\d.]+s \((.*)\)\s*$")
HOST_RE = re.compile(r"\[(\d+)/(\d+)\] (\S+) \(([^)]*)\)\s*$")
SUMMARY_RE = re.compile(r"hosts written: (\d+), of which not collected: (\d+)")
EXHAUSTED_RE = re.compile(r"crt\.sh unreachable after \d+ attempts: (.*)$")

CLASSES = ("rate_limited", "http_500", "http_502", "http_503", "http_504",
           "http_other", "timeout", "connection", "dns", "tls", "empty_answer",
           "malformed_answer", "entry_without_id", "other")


def failure_class(text: str) -> str:
    """The class of one error message, as the collector writes it."""
    t = text.lower()
    code = re.search(r"http error (\d{3})", t)
    if code:
        if code.group(1) == "429":
            return "rate_limited"
        name = f"http_{code.group(1)}"
        return name if name in CLASSES else "http_other"
    if "timed out" in t or "timeout" in t:
        return "timeout"
    if "empty body" in t:
        return "empty_answer"
    if "not json" in t or "not a list" in t:
        return "malformed_answer"
    if "entry without a crt.sh id" in t:
        return "entry_without_id"
    if any(k in t for k in ("nodename nor servname", "name or service not known",
                            "temporary failure in name resolution", "getaddrinfo")):
        return "dns"
    if any(k in t for k in ("certificate verify failed", "ssl", "tls")):
        return "tls"
    if any(k in t for k in ("connection reset", "connection refused", "connection aborted",
                            "remote end closed", "remotedisconnected", "incompleteread",
                            "broken pipe", "errno 54", "errno 61", "errno 104")):
        return "connection"
    return "other"


def read_log(text: str) -> dict:
    """Retries and pass summaries from one pass's log, attributed to hosts.

    A retry line does not name its host. The collector logs `[k/N] host
    (sector)` before it asks about a host, so a retry belongs to the last host
    named above it. The host names stay inside this function's return value and
    are used only to join with the store.
    """
    retries_by_host: dict[str, list[tuple[int, int, str]]] = {}
    summaries: list[dict] = []
    current = None
    for line in text.splitlines():
        host = HOST_RE.search(line)
        if host:
            current = host.group(3)
            retries_by_host.setdefault(current, [])
            continue
        retry = RETRY_RE.search(line)
        if retry:
            key = current or "(before the first host)"
            retries_by_host.setdefault(key, []).append(
                (int(retry.group(1)), int(retry.group(2)), failure_class(retry.group(3))))
            continue
        summary = SUMMARY_RE.search(line)
        if summary:
            summaries.append({"hosts_written": int(summary.group(1)),
                              "not_collected": int(summary.group(2))})
    return {"retries_by_host": retries_by_host, "summaries": summaries}


def final_failures(records: list[dict]) -> dict:
    """What the hosts the store holds as failed failed on, by request and class."""
    by_stage: dict[str, Counter] = {"search": Counter(), "fetch": Counter(), "other": Counter()}
    exhausted = 0
    hosts_not_collected = 0
    collected_with_errors = 0
    for rec in records:
        errors = rec.get("errors") or []
        if collection_status(rec) == NOT_COLLECTED:
            hosts_not_collected += 1
        elif errors:
            collected_with_errors += 1
        for err in errors:
            text = str(err)
            stage = "search" if text.startswith("search:") else \
                "fetch" if text.startswith("fetch ") else "other"
            cause = text.split(":", 1)[1] if ":" in text else text
            gave_up = EXHAUSTED_RE.search(cause)
            if gave_up:
                exhausted += 1
                cause = gave_up.group(1)
            by_stage[stage][failure_class(cause)] += 1
    return {
        "hosts_not_collected": hosts_not_collected,
        "hosts_collected_with_errors": collected_with_errors,
        "requests_that_exhausted_retries": exhausted,
        "by_request": {stage: dict(sorted(c.items())) for stage, c in by_stage.items() if c},
    }


def summarise(log_texts: list[str], records: list[dict]) -> dict:
    """Counts for the field-run record. Nothing in the result names a host."""
    status = {rec.get("host"): collection_status(rec) for rec in records}
    retry_classes: Counter = Counter()
    deepest: Counter = Counter()
    hosts_with_retries = 0
    recovered = 0
    passes = []
    max_attempts = None
    for text in log_texts:
        parsed = read_log(text)
        passes.extend(parsed["summaries"])
        for host, retries in parsed["retries_by_host"].items():
            if not retries:
                continue
            hosts_with_retries += 1
            for _attempt, total, cls in retries:
                retry_classes[cls] += 1
                max_attempts = total
            deepest[str(max(a for a, _t, _c in retries))] += 1
            if status.get(host) not in (None, NOT_COLLECTED):
                recovered += 1
    result = {
        "logs_read": len(log_texts),
        "passes": passes,
        "retries": {
            "attempts_per_request": max_attempts,
            "retried_requests_by_class": dict(sorted(retry_classes.items())),
            "host_passes_with_a_retry": hosts_with_retries,
            "host_passes_by_deepest_retry": dict(sorted(deepest.items())),
            "host_passes_with_a_retry_now_collected": recovered,
        },
        "store": final_failures(records),
    }
    assert_no_host_identifiers(result)
    return result


def as_markdown(summary: dict) -> str:
    """The counts as sentences and a table, for docs/FIELD-RUN.md."""
    r, s = summary["retries"], summary["store"]
    lines = [f"Logs read: {summary['logs_read']}. Passes:"]
    for i, p in enumerate(summary["passes"], 1):
        lines.append(f"- pass {i}: {p['hosts_written']} hosts written, "
                     f"{p['not_collected']} not collected")
    lines += [
        "",
        f"Retried requests by class, each line one retry "
        f"(at most {r['attempts_per_request']} attempts per request):",
        "",
        "| Class | Retries |",
        "|---|---:|",
    ]
    for cls, n in r["retried_requests_by_class"].items():
        lines.append(f"| {cls} | {n} |")
    lines += [
        "",
        f"Host passes with at least one retry: {r['host_passes_with_a_retry']}, "
        f"of which the store now holds {r['host_passes_with_a_retry_now_collected']} "
        "as collected. Deepest retry reached per host pass: "
        + (", ".join(f"retry {k}: {v}" for k, v in r["host_passes_by_deepest_retry"].items())
           or "none") + ".",
        "",
        f"Store: {s['hosts_not_collected']} hosts not collected, "
        f"{s['hosts_collected_with_errors']} collected with an error on some request, "
        f"{s['requests_that_exhausted_retries']} requests that used every attempt.",
    ]
    for stage, classes in s["by_request"].items():
        lines.append(f"- {stage}: " + ", ".join(f"{k} {v}" for k, v in classes.items()))
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="crt.sh failure classes from run logs and the store")
    p.add_argument("logs", nargs="+", type=Path, help="collect logs written under tee")
    p.add_argument("--store", type=Path, default=RAW_DIR, help="raw store (default data/raw/certs)")
    p.add_argument("--format", choices=["md", "json"], default="md")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)-7s %(message)s")
    missing = [str(path) for path in args.logs if not path.is_file()]
    if missing:
        log.error("log not found: %s", ", ".join(missing))
        return 2
    texts = [path.read_text(encoding="utf-8", errors="replace") for path in args.logs]
    records = list(HostStore(args.store).iter_records()) if args.store.is_dir() else []
    summary = summarise(texts, records)
    print(json.dumps(summary, indent=2) if args.format == "json" else as_markdown(summary), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
