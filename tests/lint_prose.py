#!/usr/bin/env python3
"""Prose lint: the parts of the writing rules a machine can check.

`CONTRIBUTING.md` states the rules. This enforces three of them over the tree,
and `make verify` runs it.

Checks:
  every tracked text file   no em-dash, and no escape that renders one
  every tracked text file   no provenance or status label in square brackets,
                            bare or in a code span, in prose, comments or
                            strings
  tracked markdown          every prose allowlist entry in the disclosure guard
                            is a host some document needs

Why each one exists:

- By 0.15.1 the tree held 28 em-dashes in four files, one of them in the HTML
  renderer, in the heading of every sector section a client receives. Removing
  them took one pass; keeping the count at zero takes a gate. Escapes count
  because the generated reports are not tracked: a renderer that writes the
  dash as an escape puts one in front of the client without the character
  ever appearing in the tree.
- Until 0.16.0 the public documents were written in the register of private
  working notes, with a bracketed label on the claims: 128 labels in 15 of 21
  markdown files, twelve more in the headers of eleven SPL, KQL and dashboard
  files a SOC loads, and one in the heading of each data section of the report
  a client reads. A label asks the reader to trust the claim. A sentence that names the command or the source
  next to the number lets the reader check it, so the documents now do that
  and the labels are gone. Provenance stays where it is data: the `provenance`
  field of every output record and export event. The README lists its values,
  and a test holds that list to the values the code emits.
- An allowlist entry no document needs admits a name for nobody and reads as
  coverage it does not have. Two infrastructure hosts were unused from sprint
  10, when they were added, to 0.15.4.

One file is exempt from the label check while its hash still matches:
`config/classification.yaml`, whose SHA-256 the committed selection manifest
records as the ruleset behind the only real run. A comment edit there would
cut that record off from its input, so the label in its comment waits for the
commit of the next run's manifest, which ends the exemption. The manifest is
read as committed at HEAD: a run writes its own into the working tree before
anything is committed, and that does not end the exemption.

What it does not check: whether a sentence says where its number comes from,
or whether the number came from a command. Those stay with review.

Exit code 1 on any violation.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ananke.collectors.disclosure import (  # noqa: E402
    _PROSE_CITATIONS,
    _PROSE_INFRASTRUCTURE,
    _UNTRACKED_SCAN_SKIP,
    CODE_FENCE_RE,
    CODE_SPAN_RE,
    HOSTNAME_RE,
)

# The words the old closed set used as labels, with the inflections a writer
# reaches for when the word is banned. A bracketed one fails anywhere.
RETIRED_LABELS = (
    "measured", "measurement", "reported", "inference", "inferred",
    "assumption", "assumed", "speculation", "speculative", "estimate",
    "estimated", "not found", "to verify", "verify", "verified", "unverified",
    "todo", "done", "deferred", "unknown",
)

# Built from code points and fragments, so this file passes its own check.
EM_DASH = chr(0x2014)
EM_DASH_ESCAPE_RE = re.compile(
    "|".join(re.escape(s) for s in (
        "\\" + "u2014", "\\" + "U0000" + "2014", "\\" + "N{EM DASH}",
        "&" + "mdash;", "&#" + "8212;", "&#x" + "2014;",
    )),
    re.IGNORECASE,
)

# A retired label in square brackets, optionally followed by free text after a
# comma or a colon. Not a markdown link, image or reference, and not an index
# such as seen[unknown], which follows a word character. A bracket followed by
# a colon is a label too, unless it opens the line: only there is it a markdown
# reference definition.
LABEL_RE = re.compile(
    r"(?<![\]!\\\w])\[("
    + "|".join(re.escape(w) for w in sorted(RETIRED_LABELS, key=len, reverse=True))
    + r")\s*(?:[,:][^\]\n]*)?\](?![(\[])",
    re.IGNORECASE,
)
REFERENCE_DEFINITION_RE = re.compile(r"^ {0,3}$")
CHECKBOX_RE = re.compile(r"^(\s*(?:[-*+]|\d+[.)])\s+)\[[ xX~]\]", re.MULTILINE)


def tracked_files(root: Path = ROOT) -> list[str]:
    """Paths git tracks, staged ones included, relative to the root.

    A checkout without `.git` falls back to a walk of the tree that skips the
    directories the disclosure guard never derives names from. An empty answer
    is returned as empty, and `main` fails on it.
    """
    try:
        out = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"],
            capture_output=True, text=True, timeout=15, check=True,
        ).stdout
        paths = sorted(p for p in out.split("\0") if p)
    except (OSError, subprocess.SubprocessError):
        paths = []
    if paths:
        return paths
    return sorted(
        p.relative_to(root).as_posix() for p in root.rglob("*")
        if p.is_file() and not _UNTRACKED_SCAN_SKIP & set(p.relative_to(root).parts[:-1])
    )


def read_texts(paths: list[str], root: Path = ROOT) -> dict[str, str]:
    """UTF-8 text by path. Binary files and files missing on disk are left out."""
    texts = {}
    for rel in paths:
        try:
            texts[rel] = (root / rel).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
    return texts


def _committed_manifest(root: Path) -> str | None:
    """The selection manifest as committed at HEAD; None without git or without one."""
    try:
        return subprocess.run(
            ["git", "-C", str(root), "show", "HEAD:./data/aggregates/selection_manifest.json"],
            capture_output=True, encoding="utf-8", timeout=15, check=True,
        ).stdout
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
        return None


def hash_pinned_files(root: Path = ROOT) -> set[str]:
    """Tracked files the committed manifest pins by SHA-256, while the hash holds.

    The pin belongs to the commit, so the manifest is read at HEAD. Read from
    the working tree, as it was to 0.18.0, it ended when a collection run wrote
    its own manifest, and the lint failed on a comment the run never touched.
    A checkout without `.git` reads the working tree.
    """
    text = _committed_manifest(root)
    try:
        if text is None:
            text = (root / "data" / "aggregates" / "selection_manifest.json").read_text(
                encoding="utf-8")
        classification = json.loads(text)["classification"]
        rel = "config/" + str(classification["rules_file"])
        digest = hashlib.sha256((root / rel).read_bytes()).hexdigest()
    except (OSError, ValueError, KeyError, TypeError):
        return set()
    return {rel} if digest == classification.get("rules_sha256") else set()


def _line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def em_dash_failures(texts: dict[str, str]) -> list[str]:
    problems = []
    for rel, text in sorted(texts.items()):
        for i, line in enumerate(text.splitlines(), start=1):
            if EM_DASH in line:
                problems.append(f"{rel}:{i}: em-dash")
            for match in EM_DASH_ESCAPE_RE.finditer(line):
                problems.append(f"{rel}:{i}: {match.group(0)!r} renders an em-dash")
    return problems


def label_failures(texts: dict[str, str]) -> list[str]:
    """A bracketed provenance or status label, wherever it stands.

    Markdown checkboxes are blanked first, so a task list is not read as a
    label; everything else, code spans and fenced blocks included, is checked,
    because a label in a code span renders on the page like any other.
    """
    problems = []
    for rel, text in sorted(texts.items()):
        scanned = CHECKBOX_RE.sub(r"\1   ", text) if rel.endswith(".md") else text
        for match in LABEL_RE.finditer(scanned):
            line_start = scanned.rfind("\n", 0, match.start()) + 1
            if (scanned.startswith(":", match.end())
                    and REFERENCE_DEFINITION_RE.match(scanned[line_start:match.start()])):
                continue
            problems.append(
                f"{rel}:{_line(scanned, match.start())}: {match.group(0)} is a "
                "bracketed label; say in the sentence where the claim comes from")
    return problems


def prose_tokens(markdown: dict[str, str]) -> set[str]:
    """What the prose scan sees: host-shaped tokens outside code."""
    tokens: set[str] = set()
    for text in markdown.values():
        stripped = CODE_SPAN_RE.sub(" ", CODE_FENCE_RE.sub(" ", text))
        tokens.update(m.lower() for m in HOSTNAME_RE.findall(stripped))
    return tokens


def allowlist_failures(
    markdown: dict[str, str],
    citations: frozenset[str] = _PROSE_CITATIONS,
    infrastructure: frozenset[str] = _PROSE_INFRASTRUCTURE,
) -> list[str]:
    """An entry is needed only if the prose scan would otherwise reject a token
    a tracked document contains. A host named only inside a code span is never
    scanned, so it does not keep its entry alive."""
    seen = prose_tokens(markdown)
    problems = []
    for name, entries in (("_PROSE_CITATIONS", citations),
                          ("_PROSE_INFRASTRUCTURE", infrastructure)):
        for entry in sorted(entries - seen):
            problems.append(
                f"{name}: {entry} appears in no tracked document; remove the entry")
    return problems


def main() -> int:
    texts = read_texts(tracked_files())
    markdown = {rel: text for rel, text in texts.items() if rel.endswith(".md")}
    if not texts or not markdown:
        print("FAIL  no tracked files to check; an empty check is not a pass")
        return 1

    pinned = hash_pinned_files()
    labelled = {rel: text for rel, text in texts.items() if rel not in pinned}
    for rel in sorted(pinned):
        print(f"SKIP  labels in {rel}: pinned by SHA-256 in the selection manifest")
    checks = (
        (em_dash_failures(texts), f"no em-dash in {len(texts)} tracked text files"),
        (label_failures(labelled),
         f"no bracketed provenance or status label in {len(labelled)} tracked text files"),
        (allowlist_failures(markdown),
         f"{len(_PROSE_CITATIONS) + len(_PROSE_INFRASTRUCTURE)} prose allowlist "
         f"entries, each needed by one of {len(markdown)} documents"),
    )
    problems = []
    for found, ok in checks:
        if found:
            problems += found
        else:
            print(f"OK    {ok}")
    for p in problems:
        print(f"FAIL  {p}")
    print(f"{len(problems)} violation(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
