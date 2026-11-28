# Field run

Protocol for running the passive pipeline against a real target set, and the
record of what happened when it was run.

A run against public infrastructure behaves differently from a run against
`pqc-fixture`. Fixtures are complete, fast and well-formed by construction.
Certificate Transparency is none of those. This document exists so that the
difference is written down at the time rather than reconstructed later from
memory, and so that the next run does not rediscover the same failures.

---

## 1. Decisions to freeze before collection

Each of these is expensive to change afterwards, because changing it invalidates
the store and forces a repeat of the pull.

**Retention scope.** `CrtShClient.search` passes `exclude=expired` by default
and `--leaves` defaults to 2, so a store holds at most the two most recently
logged unexpired certificates per host. That is the correct scope for measuring
current posture. It is the wrong scope for anything that reads issuance history,
including the cadence proposal in `ROTATION-CADENCE.md`. A run intended to feed
both must widen `--leaves` and stop excluding expired entries, and must say so
here before it starts.

**Suppression threshold.** Set it once, at selection. `pqc-select
--min-bucket` writes it into the manifest, and aggregation and scoring read it
from there. Since 0.15.5 a different `--min-bucket` on `pqc-collect` or
`pqc-score` fails with exit 2 unless `--min-bucket-override-reason` records why,
and the reason is written into the output. The threshold is counted on hosts
with a parsed certificate.

**Modality.** One store holds one modality. `MixedModalityError` enforces this,
but the cheaper control is not to point a first-party collection at a store that
already holds public CT records.

## 2. Command sequence

Under `tee`, always. A run whose failures were not captured cannot be described
later; it is the most avoidable loss in the exercise.

Set the pinned ranking file, the rank cut-off and the threshold first. The
values below are examples; the block is safe to paste into zsh as written.

```
export RUN_ID="$(date +%Y%m%d-%H%M)"
export RANKING="tranco_2026_07.csv"
export TOP="10000"
export MIN_BUCKET="5"
mkdir -p "runs/$RUN_ID"
pqc-select --ranking "$RANKING" --suffix .pl --top "$TOP" --min-bucket "$MIN_BUCKET" 2>&1 | tee "runs/$RUN_ID/select.log"
pqc-collect --targets config/targets.yaml -v 2>&1 | tee "runs/$RUN_ID/collect.log"
pqc-collect --aggregate-only 2>&1 | tee "runs/$RUN_ID/aggregate.log"
pqc-report --format md --out docs/report.md
```

`runs/` holds host names and stays out of version control.

## 3. Run record: 2026-08-06

Selection 01:35Z, aggregation 01:51Z. Ranking `top-1m.csv`, SHA-256 recorded in
the manifest, filters `.pl` and rank ≤ 138507, 1000 rows in scope after filters.

**Selection outcome.** 139 domains classified into nine sectors: government 47,
education 29, media 26, retail 12, telecom 9, finance 8, energy 5, healthcare 2,
legal 1. 861 rows unclassified. Healthcare and legal fell below the selection
threshold and were marked for downstream suppression.

**Collection outcome, partial.** The aggregate covers education only: 12 hosts
observed, 3 with a parsed certificate. Eight selected sectors produced no
records. The operator attributes this to errors returned by crt.sh during the
run.

**Failure modes: not captured.** The run was not put under `tee` and no journal
excerpt was preserved, so the errors are known to have happened and are not
known to have been rate limiting, query timeouts, 5xx responses, or a mixture.
This is recorded as a gap rather than guessed at. It is also the reason section
2 makes `tee` mandatory rather than advisory.

**Nine of twelve education hosts produced no certificate.** Ambiguous between an
incomplete collection and genuine CT silence for those names. The aggregate
reports `hosts_observed` and `hosts_with_certificate` separately, so the
ambiguity is visible, but nothing currently distinguishes the two causes. Worth
separating, because "no certificate in CT" is itself a finding and "we did not
finish asking" is not.

**Classification collisions on a real list.** Four domains matched rules from
more than one sector, resolved by config order, first match wins:
`energy.contains:oze | media.contains:radio`,
`finance.contains:fundusz | government.suffix:.gov.pl`,
`government.contains:samorzad | media.contains:portal`,
`government.suffix:.gov.pl | media.contains:portal`. Each is one domain. On a
sector the size of finance at 8, one domain is 12.5% of the denominator, so rule
order in `config/classification.yaml` is a free parameter that moves published
numbers. There is no sensitivity analysis for it. The collisions being counted
rather than resolved silently is what makes this visible at all.

**Suppression threshold disagreement.** The manifest records `min_bucket_size: 5`
and the aggregate records 1. Education at 12 hosts observed clears either,
nothing was suppressed, and every label in the bucket described the 3 hosts with
a certificate. The defect is that the two could disagree without anything
noticing, and that the check counted hosts no label describes.

**Re-derived in 0.15.5.** Under the reconciled rule, education is below the
minimum: 3 hosts with a certificate against 5. The committed aggregate was
re-derived from the committed 2026-08-06 aggregate, not from the raw store:
suppression only removes sectors, and whether a sector is removed depends on
`hosts_with_certificate`, which the old file carries. It now publishes no
sector, records the threshold it applied and where it came from, and lists
education as suppressed. Only `generated_at` would differ from an aggregation
re-run over the same store.

**Disclosure guard.** No `DisclosureViolation` raised. `lint-disclosure` reports
0 violations across committed artefacts including the regenerated report.

**What the fixtures did not predict.** Fixture estates are fully populated, so
the host-without-certificate case, the partial-collection case and the
cross-invocation threshold divergence had no fixture analogue. All three
appeared on first contact with real data.

## 4. History check: 2026-11-15

`[measured]` All 29 commits on `main` up to v0.15.1 were read for committed
sector data, because a code fix does not clean what history already holds.
`data/aggregates/` has only ever tracked `sectors.json` and
`selection_manifest.json`. `docs/report.md` carried sector rows in two versions:

- 2026-08-05: logistics, 34 hosts, modality `D_first_party_offline`. A minimum
  bucket of 1 is the designed regime for a first-party estate.
- 2026-08-06: education, 12 hosts observed, minimum recorded as 1 against a
  manifest recorded at 5.

No emitted sector bucket in either version held fewer than 5 hosts observed.
The education bucket held 3 hosts with a certificate, which is what its labels
described, and 0.15.5 counts the threshold on that number.

## 5. Open items this run produced

Tracked in `TODO.md`: distinguish no certificate from not collected (T20), rule-order sensitivity (T21), complete the
collection across the remaining eight sectors under `tee` (T23), and
characterise crt.sh failure modes from a captured log (T24).
