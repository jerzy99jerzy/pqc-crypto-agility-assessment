# Field run

Protocol for running the passive pipeline against a real target set, and the
record of what happened when it was run.

A run against public infrastructure behaves differently from a run against
`pqc-fixture`. Fixtures are complete, fast and well-formed by construction,
and Certificate Transparency, queried through crt.sh, is often none of those.
This document records the difference at the time of the run, so the next run
starts from the failures already found.

---

## 1. Decisions to freeze before collection

Each of these is expensive to change afterwards, because changing it invalidates
the store and forces a repeat of the pull.

**Selection.** Up to 0.18.0 the only selection was a slice of a public ranking,
classified by keywords in the domain name. The run of 2026-12-22 showed what
that buys: faculty and department sites in education, small services, two
healthcare names and one legal name, and no transport, water or digital
infrastructure. From 0.19.0 a run can select from a seed list instead
(`pqc-select --seed`): entities named by hand from public registers, one main
domain each, every sector citing its frame. Before a seed run, every domain is
checked against the system resolver, a name that does not resolve is removed,
and the store of any earlier selection is moved aside, so the aggregate
describes one sample.

**Retention scope.** Up to 0.16.1, `CrtShClient.search` was called with
`exclude=expired` and `--leaves` defaulted to 2, so a store held at most the two
most recently logged unexpired certificates per host, which fits a reading of
current posture and nothing else. From 0.17.0 the collector queries with
expired entries included, keeps every issuance as metadata (dates, serial,
issuing CA id), at most the 500 most recent per host, and still fetches and
parses only the current certificates, two per host. The cadence metric in
`ROTATION-CADENCE.md` reads dates only, so it needs no wider `--leaves`. A run
that uses `--no-history` keeps the old scope and has to say so here before it
starts. A history query for a busy name returns the largest answer the client
asks for, and `--timeout` (default 45 seconds) sets how long it waits; from
0.18.0 a connection that breaks while the answer is read is retried. From
0.20.0 a name with no current certificate costs a second query, for
`www.<name>`, unless the run uses `--no-www-fallback`, which it has to say here
before it starts.

**Suppression threshold.** Set it once, at selection. `pqc-select
--min-bucket` writes it into the manifest, and aggregation and scoring read it
from there. Since 0.15.5 a different `--min-bucket` on `pqc-collect` or
`pqc-score` fails with exit 2 unless `--min-bucket-override-reason` records why,
and the reason is written into the output. The threshold is counted on hosts
with a parsed certificate.

**Modality.** One store holds one modality. `MixedModalityError` enforces this,
and the cheaper control is to keep a first-party collection away from a store
that already holds public CT records.

## 2. Command sequence

Every command runs under `tee`. Section 3 shows what a run without a log loses:
the errors happened, and nobody can say which errors they were.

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
pqc-runlog runs/$RUN_ID/collect*.log | tee "runs/$RUN_ID/failures.md"
pqc-report --format md --out docs/report.md
```

`runs/` holds host names and stays out of version control. `failures.md` holds
counts only: it is what this record quotes for failure classes (T24).

A rerun without `--force` asks again only for the hosts the previous pass did
not collect, so a run that ends with hosts not collected is repeated with a
new log file for each pass, `collect-1.log`, `collect-2.log` and so on, and
`pqc-runlog` reads them together. When the targets file is kept and the
ranking is not, `pqc-select --ranges-from config/targets.yaml` adds the
rule-order ranges (T21) to the committed manifest without a new selection.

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
excerpt was kept, so the errors are known to have happened, and whether they
were rate limiting, query timeouts, 5xx responses or a mixture is unknown. The
gap stays recorded as a gap, and it is why section 2 makes `tee` mandatory.

**Nine of twelve education hosts produced no certificate.** Either the
collection was incomplete or CT holds no certificate for those names. The
aggregate of this run reports `hosts_observed` and `hosts_with_certificate`
separately, so the ambiguity is visible, and nothing in it tells the two causes
apart. "No certificate in CT" would be a finding about the host; "we did not
finish asking" is a finding about the run. From 0.17.0 the aggregate counts
them apart, as `hosts_without_certificate` and `hosts_not_collected` (T20), and
a rerun asks again for every host not collected. This run's aggregate predates
that and keeps the one number.

**Classification collisions on a real list.** Four domains matched rules from
more than one sector, resolved by config order, first match wins:
`energy.contains:oze | media.contains:radio`,
`finance.contains:fundusz | government.suffix:.gov.pl`,
`government.contains:samorzad | media.contains:portal`,
`government.suffix:.gov.pl | media.contains:portal`. Each is one domain. In a
sector the size of finance, 8 domains, one domain is 12.5% of the denominator,
so rule order in `config/classification.yaml` is a free parameter that moves
published numbers, and no sensitivity analysis covers it yet (T21). The
collisions are visible only because selection counts them.

**Suppression threshold disagreement.** The manifest records `min_bucket_size: 5`
and the aggregate records 1. Education at 12 hosts observed clears either,
nothing was suppressed, and every label in the bucket described the 3 hosts with
a certificate. The defect is that the two could disagree without anything
noticing, and that the check counted hosts no label describes.

**Re-derived in 0.15.5.** Under the reconciled rule, education is below the
minimum: 3 hosts with a certificate against 5. The committed aggregate was
re-derived from the committed 2026-08-06 aggregate, because suppression only
removes sectors and the decision depends on `hosts_with_certificate`, which the
old file carries. It now publishes no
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

All 29 commits on `main` up to v0.15.1 were read for committed sector data,
because a code fix does not clean what history already holds.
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

Tracked in `TODO.md`: distinguish no certificate from not collected (T20),
rule-order sensitivity (T21), complete the collection across the remaining
eight sectors under `tee` (T23), and characterise crt.sh failure modes from a
captured log (T24).
