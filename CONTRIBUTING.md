# Contributing

## The gate

One command has to pass before anything is committed:

```bash
make verify
```

CI calls the same target and restates none of its steps, so green here means
green there. It runs the test suite with its coverage floor, ruff and mypy, the
Sigma and SPL structure checks, the scoring config validator, the limitations
registry, the repository map, the disclosure scan and the prose lint. The
`verify` line in the `Makefile` is the authoritative list.

Stage new documentation before running it. The prose scan derives the permitted
filenames from `git ls-files`, so the name of an untracked file is not yet
known to it.

## Branches, pull requests and releases

`main` takes changes through a pull request only, including documentation and
typo fixes, and `make verify` runs green before a branch is pushed.

- One topic branch per change, named for the thing rather than the activity:
  `feat/`, `rules/`, `fix/`, `docs/`, `chore/`, `refactor/`.
- One pull request carries one version increment or none. A sprint is a MINOR
  release; a fix or a document-only change is a PATCH.
- Inside a branch, in order: code with its tests, then the documents, then the
  version bump alone, touching only `pyproject.toml`.
- Pull requests merge by rebase, so the bump stays a one-line commit and the
  log reads as a version ledger. Squash is refused on a pull request that
  carries a bump.
- An annotated tag `vX.Y.Z` is cut on `main` after the merge, once the merged
  commit is read with `git show --stat`, and pushed by name, never with
  `--tags`.
- The pull request body follows `.github/PULL_REQUEST_TEMPLATE.md`, whose
  checklist lines each come from a defect this repository shipped.

`ENGINEERING.md` section 14 records where this procedure departs from the
portfolio standard.

## Non-negotiables

Code enforces each of these, and review does not have to.

- **No host-level data in commits.** `data/raw/` and `config/targets.yaml` are
  git-ignored. `tests/lint_disclosure.py` fails the build if a target list ever
  becomes tracked or if a host identifier reaches a committed aggregate.
- **No organisation named next to a finding.** Aggregation is by sector with a
  minimum bucket size. Certificate fingerprints count as host identifiers.
- **A provenance value on every output record.** The values are listed once, in
  the README's Provenance field section, and a test holds that list to the
  values the code emits. A composite value inherits the weakest provenance of
  its inputs.
- **No hardcoded model constants.** Weights, horizons and thresholds live in
  `ananke/scoring/weights.yaml` and `config/`.
  `test_no_hardcoded_weights_in_scoring_module` guards against drift back into
  code.
- **The active probe touches allowlisted hosts only.** Third-party estate is
  passive, public data only. The split is enforced in
  `ananke/active/handshake_demo.py` and in the directory layout; do not cross
  it.
- **The Splunk export carries what is committed, and nothing more.**
  `pqc-splunk` reads `data/aggregates/` only and guards every event alone. A new
  artefact is exported only after a builder maps it, and a new field joins the
  contract table in `tests/test_sprint16.py` in the same commit; a renamed or
  removed field moves the contract to `ananke-splunk/2`.

## Prose

The repository's prose follows the same discipline as its code, and
`tests/lint_prose.py` checks the parts a machine can check.

- No em-dashes anywhere in the tree. A hyphen with spaces or a comma does the
  job.
- No bracketed provenance or status labels, in documents, comments, headers or
  generated reports. A sentence says where its claim comes from: the command
  that produced the number, the document it was read from, or that it has not
  run against live data yet, with the TODO item that will run it. If you add a
  number, say where it came from in the same sentence.
- No word that only vouches for the sentence it sits in, such as "honest",
  "genuinely" or "load-bearing", and no paragraph that ends by restating
  itself. Say a thing once, where it belongs.
- A cited source gets a link. The prose scan admits a reviewed list of citation
  hosts, `_PROSE_CITATIONS` in `ananke/collectors/disclosure.py`; adding one is
  a reviewed change, and an entry no document cites fails the build.
- Command blocks are safe to paste into zsh: no inline `#` comments, globs
  quoted, no `<placeholder>` arguments, since `<` is a redirection there.
- A command that reads input is one line in a block of its own, because it
  takes the rest of a paste as its answer. A secret is read with
  `IFS= read -rs`, so it is neither echoed nor trimmed, and is never written
  into the block; a check on it prints its length, never a fragment, and the
  clipboard it came through is emptied after use.
- A changelog entry names the defect, not the change, and every count in it
  comes from a command.

## A claim about the tool is a test

The "What this assessment will not tell you" section of the README is the part a
reviewer reads most carefully, and the easiest part of the repository to falsify
by accident: a limitation stops being true when a capability lands three sprints
later and nobody re-reads the sentence. That has happened once. The section
claimed the assessment does not see cryptography at rest while a query
enumerating stored asymmetric keys had shipped sprints earlier, and three code
reviews missed it because the drift was between the code and what the repository
says about itself.

The rule that follows: **every bullet in that section is registered in
`tests/lint_limitations.py` with probes, and `make verify` runs the check.**
The check is bidirectional and fails closed: a new bullet with no registry
entry fails, and a registry entry whose bullet was removed fails, so a
limitation cannot be added, removed, or reworded without a decision about what
evidence would falsify it. A `must_exist` probe asserts the code property that
makes a claim true is still present; a `must_not_exist` probe asserts the
capability a claim denies has not appeared. A claim no pattern can prove
carries a `note` explaining why it is reviewed by hand. Since 0.15.2 the same
check covers the list the generated reports print.

The same treatment covers the repository map (`make lint-layout`) and the
assertion that CI calls the single gate. The principle behind all of it is
`ENGINEERING.md` section 0.

## Adding a detection rule

Structure must parse: `make lint-sigma` for Sigma, `make lint-spl` for the SPL
pack. Every rule carries a validation-status expectation in
`detection/README.md`. If you have not run it against a live sensor or tenant,
its row says so, with the source its field names came from.

A search or a dashboard panel over the Splunk export reads `ananke:*`
sourcetypes of the current contract only, shows every count of vulnerable keys
with its unknown count, and stays inside the budget the dashboard tests hold it
to: at most six searches dispatched on open, none refreshing.

## Optional pre-commit hook

```bash
cat > .git/hooks/pre-commit <<'HOOK'
#!/bin/sh
make verify || { echo "make verify failed; commit aborted"; exit 1; }
HOOK
chmod +x .git/hooks/pre-commit
```
