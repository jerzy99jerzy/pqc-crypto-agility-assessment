## Summary

One paragraph. What changed and why, in architectural terms.

## Version

`0.0.0 -> 0.0.0`, or: no version change.

## Invariants touched

Named invariants this PR affects, with the test that pins each one.
Example: tri-state classification (`test_unknown_oid_returns_none`),
disclosure guard (`test_a_fingerprint_fails_the_structural_guard_in_any_position`).

## Ethics scope

Modality A (passive, third-party) / modality B (active, self and reference) /
neither. Targets added to the allowlist, if any, with the reason.

## Provenance

New or changed claims in the documents, each with the command or source it
rests on.

## Gate

```
make verify: clean
pytest:      N passed, coverage X% (baseline Y%)
```

## Self-review

Every line comes from a defect this repository shipped.

- [ ] `git rev-parse --show-toplevel` printed this repository before the first commit
- [ ] the version bump is its own commit and touches only `pyproject.toml`
- [ ] a classifier this PR touches returns `None` for an input it does not recognise, with a test (F1, F2)
- [ ] every new writer into `data/aggregates/` calls the guard before it writes (F3, 0.8.0, 0.15.6)
- [ ] a committed aggregate that changed states its suppression basis (0.15.5)
- [ ] every diagram that draws a module this PR changes is redrawn in it (0.15.3)
- [ ] generated text is re-rendered and committed with the code that emits it (0.15.2)
- [ ] a fact changed in one document was grepped for across the tree
- [ ] the new tests fail against the previous release

## Out of scope

What this leaves out on purpose, so review does not chase it.
