# Rotation cadence as a crypto-agility proxy

Status: proposal. Collection keeps the issuance history from 0.17.0; the
metric itself is not implemented (T31).
Drafted: 2026-08-06
Companion document: `COMPETITORS.md`

Each section says what its claims rest on: a primary source with the date it
was checked, our judgement, an assumption, or a search that found nothing,
which is weaker evidence than absence.

## Thesis

The standard output of a passive certificate assessment is the share of an
estate still using quantum-vulnerable public-key algorithms. That number is a
snapshot of state. It is cheap to reproduce from public data, and it converges
on the same answer everywhere.

It converges because the ecosystem leaves it no room to vary. As checked on
2026-08-06, public certificate authorities had issued no ML-DSA roots that chain
into the Mozilla, Apple, Microsoft or Chrome trust stores, the CA/Browser Forum
had no merged baseline requirement permitting ML-DSA in publicly trusted
certificates, and no major browser negotiated ML-DSA for the server certificate
by default. A ballot to permit it was being drafted then. This paragraph was not
re-checked for the 2026-11-15 revision.

So the current algorithm mix says little about whether an organisation will
meet the 2030 milestone. Whether it can change algorithms at all says more, and
that capability leaves a trace in Certificate Transparency: the interval between
successive issuances for the same name.

In our judgement, an estate that reissues on a short automated cycle has a
working change mechanism and can migrate whatever it runs today. An estate on
manual renewals has no such mechanism, and its algorithm mix matters little
until it builds one. Two organisations with identical RSA-2048 percentages can
sit on opposite sides of the 2030 deadline for this reason alone.

## Position against existing tooling

Scanners observe the endpoint as it is now. Cadence is visible only in the
issuance history, which lives in the CT log and never in the handshake, so a
tool that reads CT for state discards the timestamps that carry the signal.

A first-pass competitor review, dated 2026-08-06, is in `COMPETITORS.md`. It
found the collection layer to be a commodity, the ethics and scope-guard
posture implemented independently elsewhere, and the headline passive finding
already published from Certificate Transparency data.

The same pass found no tool or paper reporting issuance cadence as a
migration-capability signal for third-party estates. Four search queries cannot
prove absence, so client-facing material says "we have not found" and never
"nobody does this". With that wording, cadence and the detection layer are the
two elements of the project's stated differentiation the review left standing.

## Definition

For each registrable domain in scope, over a fixed observation window:

- **Issuance interval.** Median days between consecutive CT entries for the same
  subject name, precertificates excluded so that a single issuance is not
  counted twice.
- **Cadence class.** A band expressed as a fraction of the maximum validity
  permitted at the time of issuance. The regulatory section below shows why a
  band in absolute days breaks.
- **Dispersion.** Variance of the interval. Low variance at a short interval is
  the signature of automation; high variance is the signature of people.
- **Coverage.** Share of names in the estate falling in each class, reported per
  entity as well as per certificate.

The output is a capability band per entity, reported next to the algorithm mix
and never folded into it.

## Regulatory context that reshapes the metric

Maximum validity for publicly trusted TLS certificates is being cut on a
published schedule by
[CA/Browser Forum Ballot SC-081v3](https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/):
200 days from March 2026, 100 days from March 2027, 47 days from March 2029.
Let's Encrypt made an opt-in six-day profile
[generally available](https://letsencrypt.org/2026/01/15/6day-and-ip-general-availability)
on 2026-01-15 and has said it intends to shorten its default lifetime over the
coming years. Both were checked on 2026-08-06 and again on 2026-11-15.

The schedule has two consequences for the metric.

**A short interval will stop discriminating.** Once the ceiling forces everyone
below 100 days, a short median interval no longer separates a capable estate
from a compliant one. What keeps the signal is the dispersion around the
interval and the presence of gaps, where manual processes stay visible.

**The schedule is a natural experiment.** In our judgement, each step down is a
forced change event with a known date, and an estate that cannot automate will
show it at the boundary: late reissuance, expiry gaps, a scramble in the weeks
before each cut-off. Behaviour across the March 2026 step is already in the log,
which makes it the cheapest available evidence of whether an organisation's
change mechanism works. It can be read only if historical records are retained.

## What this metric does not say

- CT records issuance. A short interval shows that a certificate was minted,
  and the endpoint may still serve an older one.
- Cadence indicates a working change mechanism for publicly trusted TLS
  certificates specifically. It says nothing about code-signing keys, embedded
  device certificates, internal PKI, or cryptography at rest.
- Bands have to be relative to the lifetime ceiling, which moves in March 2026,
  2027 and 2029. Expressed in absolute days, the same estate would appear to
  improve without changing anything. Relative bands are an assumption until
  they are tested on an estate whose automation is known (open question 3).
- No reissuance inside the window is ambiguous: a stagnant estate, or a
  long-lived certificate issued before the window opened. The two cannot be
  separated without extending the window, so they are reported as one class
  and never collapsed into "manual".
- A short cadence that a CDN or hosting provider achieves on the customer's
  behalf shows the provider's automation. For an estate largely fronted by a
  third party, CT alone cannot tell the two apart.

## Dependency this creates on collection

The metric needs historical issuance records. A collection run filtered to
currently valid certificates discards the rows the metric reads, so retention
scope has to be decided before the first real run, or the run has to be
repeated. From 0.17.0 the collector keeps them: one query per host with expired
entries included, every issuance kept once per serial as `not_before`,
`not_after`, `entry_timestamp`, serial and issuing CA id, at most the 500 most
recent per host. The dates come from the metadata surface, so no past
certificate is fetched. A run with `--no-history` keeps none.

## Open questions

1. Observation window length, traded off against crt.sh query cost and against
   the ambiguity of the stagnant class.
2. Whether cadence enters the HNDL score as an input or stays a separate axis.
   In our judgement a separate axis is easier to defend: cadence is capability,
   HNDL is exposure, and averaging them hides the case that matters most, long
   exposure with no change mechanism.
3. Calibration of the bands against an estate whose automation is known, which
   needs a first-party or reference target set.
