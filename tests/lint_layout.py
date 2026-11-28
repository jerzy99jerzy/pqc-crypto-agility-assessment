#!/usr/bin/env python3
"""Check the README's repository map against the tree.

The map went stale for four sprints without anyone noticing: it still showed
`collectors/`, `active/`, `scoring/`, `inventory/` and `reporting/` as
top-level packages after they moved under `ananke/` in v0.10.0, and it was
missing eight files added since. Caught by a reader, not by a review, which is
the same way the stale limitations claim was caught in v0.13.1.

The same answer applies: a claim the repository makes about itself should be
executable. This is the layout half of `lint_limitations.py`.

Two directions, both fail the build:

- a path drawn in the map that does not exist on disk, which is what a rename
  or a refactor leaves behind;
- a path on disk at map depth that the map does not mention, which is what a
  new module leaves behind.

Not every file is in scope. The map is a reader's orientation, not an
inventory, so leaf files inside `detection/`, `config/` and `data/` are
represented by their directory. What is in scope is every directory the map
draws, and every Python module under `ananke/` and `tests/`, because those are
the paths a reader navigates by.

Run through `make lint-layout`.
"""
from __future__ import annotations

import re
import subprocess
import sys
from fnmatch import fnmatchcase
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README = ROOT / "README.md"

MAP_RE = re.compile(r"```\n(pqc-crypto-agility-assessment/.*?)```", re.S)
ENTRY_RE = re.compile(r"[├└]── ([A-Za-z0-9_.\-]+/?)")

# Directories whose leaves the map represents by the directory itself.
SUMMARISED = {"detection", "config", "data", "tests/fixtures", ".github"}

SKIP_PARTS = {".git", "__pycache__", ".pytest_cache", ".venv", "venv",
              "dist", "build", ".ruff_cache", ".mypy_cache"}

# A drawn path must exist on disk *unless git ignores it*. Derived, not
# enumerated, and that distinction is the whole point of this block.
#
# The hand-written version of this exemption failed in CI twice: first on
# `docs/report.md`, which is generated, then on `data/raw`, which is created at
# runtime and git-ignored. Each time the fix was to add one more literal, which
# is precisely the maintenance trap that the hand-maintained disclosure
# allowlist fell into in sprint 8 and that was solved there by deriving from
# `git ls-files`. Applying the same answer here rather than a third literal.
#
# The rule reads cleanly: if the repository ignores a path, a clean checkout
# will not have it, and the map is still right to draw it - a reader needs to
# know where output lands. If the repository does not ignore it and it is
# missing, that is drift.
# Output whose tracking status legitimately differs between clones: generated
# on demand, committed in one working copy and absent in another. Ignoring is
# not the right signal for these, so they are listed. Kept short and separate
# from the derived rule so the two mechanisms stay distinguishable.
GENERATED = {"report.md", "report.html", "sectors.json",
             "hndl_sector_scores.json", "estate_completeness.json",
             "key_inventory.json"}


class GitignoreFallback:
    """The part of gitignore semantics this repository's `.gitignore` uses.

    Until 0.15.7 the check asked `git check-ignore` and nothing else, so on a
    release tarball or a Docker `COPY` without `.git` every ignored path the map
    draws (`data/raw/`) was reported as drift and `make verify` failed (T22).
    When git does not know the tree, the same question is answered from the
    file git would have read.

    Covered: comments and blank lines, `!` negation with the last match
    winning, a trailing `/` for directories only, a leading or inner `/`
    anchoring the pattern to the root, `*`, `?` and `[...]` within one path
    component, and `**` across components. A path under an ignored directory is
    ignored, as in git, which cannot re-include it. Not covered, because this
    repository has none: nested `.gitignore` files, `.git/info/exclude`, the
    global excludes file, and escaped leading characters.
    """

    def __init__(self, text: str) -> None:
        self.rules: list[tuple[bool, bool, bool, list[str]]] = []
        for raw in text.splitlines():
            line = raw.rstrip()
            if not line or line.startswith("#"):
                continue
            negate = line.startswith("!")
            if negate:
                line = line[1:]
            dir_only = line.endswith("/")
            body = line.rstrip("/")
            anchored = body.startswith("/") or "/" in body
            body = body.lstrip("/")
            if body:
                self.rules.append((negate, dir_only, anchored, body.split("/")))

    @staticmethod
    def _match(pattern: list[str], parts: list[str]) -> bool:
        if not pattern:
            return not parts
        if pattern[0] == "**":
            return any(GitignoreFallback._match(pattern[1:], parts[i:])
                       for i in range(len(parts) + 1))
        return bool(parts) and fnmatchcase(parts[0], pattern[0]) and \
            GitignoreFallback._match(pattern[1:], parts[1:])

    def _decide(self, parts: list[str], is_dir: bool) -> bool:
        ignored = False
        for negate, dir_only, anchored, pattern in self.rules:
            if dir_only and not is_dir:
                continue
            if anchored:
                hit = self._match(pattern, parts)
            else:
                hit = any(self._match(pattern, parts[k:]) for k in range(len(parts)))
            if hit:
                ignored = not negate
        return ignored

    def ignores(self, rel: str, is_dir: bool) -> bool:
        parts = [p for p in rel.split("/") if p]
        for depth in range(1, len(parts) + 1):
            if self._decide(parts[:depth], is_dir if depth == len(parts) else True):
                return True
        return False


def _fallback() -> GitignoreFallback | None:
    """The matcher, or None when git knows the tree and should be asked."""
    return _fallback_for(str(ROOT))


@lru_cache(maxsize=8)
def _fallback_for(root_str: str) -> GitignoreFallback | None:
    # Keyed on the root, because tests point ROOT at a temporary tree.
    root = Path(root_str)
    try:
        out = subprocess.run(["git", "-C", root_str, "rev-parse", "--show-toplevel"],
                             capture_output=True, text=True, timeout=10)
        if out.returncode == 0 and Path(out.stdout.strip()).resolve() == root.resolve():
            return None
    except (OSError, subprocess.SubprocessError):
        pass
    gitignore = root / ".gitignore"
    if not gitignore.is_file():
        # Neither git nor its input: fail closed, and every ignored path the
        # map draws is reported rather than silently excused.
        return GitignoreFallback("")
    return GitignoreFallback(gitignore.read_text(encoding="utf-8"))


def _git_ignores(name: str) -> bool:
    """True when git would ignore a path with this name anywhere in the tree.

    Asks git when git knows the tree, and reads `.gitignore` when it does not
    (T22). Fails closed when neither is available: the answer is False, so a
    missing path is reported rather than silently excused.
    """
    # Both forms of every candidate. A pattern written `data/raw/` matches a
    # directory, and once the directory is gone git cannot tell the path was
    # one, so the bare form misses exactly in the situation this check exists
    # for: a clean checkout where the path was never created.
    candidates = []
    for prefix in ("", "data/", "docs/"):
        candidates += [f"{prefix}{name}", f"{prefix}{name}/"]
    fallback = _fallback()
    if fallback is not None:
        return any(fallback.ignores(c, is_dir=c.endswith("/")) for c in candidates)
    for candidate in candidates:
        try:
            result = subprocess.run(
                ["git", "-C", str(ROOT), "check-ignore", "-q", candidate],
                capture_output=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            return False
        if result.returncode == 0:
            return True
    return False


def _git_ignores_path(rel: Path) -> bool:
    """True when git ignores this exact relative path.

    `_git_ignores` probes a bare name against a few likely parents, which is
    what the drawn-but-absent direction needs: the path is gone, so there is no
    real path to ask about. Here the path exists, so ask about it directly.
    """
    fallback = _fallback()
    if fallback is not None:
        return fallback.ignores(rel.as_posix(), is_dir=(ROOT / rel).is_dir())
    try:
        result = subprocess.run(
            ["git", "-C", str(ROOT), "check-ignore", "-q", str(rel)],
            capture_output=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


def _mapped_names() -> set[str]:
    block = MAP_RE.search(README.read_text(encoding="utf-8"))
    if not block:
        print("FAIL  no repository map found in README.md")
        sys.exit(1)
    return {m.rstrip("/") for m in ENTRY_RE.findall(block.group(1))}


def _expected_names() -> set[str]:
    """Names the map is expected to mention: every tracked directory, plus every
    Python module under the package and the test directory."""
    expected: set[str] = set()
    for path in ROOT.rglob("*"):
        rel = path.relative_to(ROOT)
        parts = rel.parts
        if SKIP_PARTS & set(parts) or "egg-info" in str(rel):
            continue
        if any(str(rel).startswith(s + "/") for s in SUMMARISED):
            continue
        # Git-ignored output directories are not part of the map. v0.14.3
        # derived this exemption from gitignore for the drawn-but-absent
        # direction and left this one enumerated in SKIP_PARTS, so the first
        # ignored directory nobody had thought to enumerate (`runs/`) broke the
        # gate. Same rule, both directions.
        if _git_ignores_path(rel):
            continue
        if path.is_dir():
            if not parts[0].startswith("."):
                expected.add(path.name)
        elif parts[0] in ("ananke", "tests") and path.suffix in (".py", ".yaml"):
            # `__init__.py` marks a package rather than telling a reader
            # anything; the map draws the package instead.
            if path.name != "__init__.py":
                expected.add(path.name)
    return expected


def main() -> int:
    mapped = _mapped_names()
    expected = _expected_names()

    drawn_but_absent = sorted(
        name for name in mapped - GENERATED
        if not _git_ignores(name)
        if not any(p.name == name for p in ROOT.rglob(name)
                   if not (SKIP_PARTS & set(p.relative_to(ROOT).parts)))
    )
    present_but_undrawn = sorted(expected - mapped)

    failures = []
    for name in drawn_but_absent:
        failures.append(f"map draws {name!r}, which is not in the tree - "
                        "a rename or removal left the map behind")
    for name in present_but_undrawn:
        failures.append(f"{name!r} exists and the map does not mention it - "
                        "add it, or add its directory to SUMMARISED if the map "
                        "should represent it by its parent")

    for f in failures:
        print(f"FAIL  {f}")
    if not failures:
        print(f"OK    repository map matches the tree "
              f"({len(mapped)} entries checked)")
    print(f"{len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
