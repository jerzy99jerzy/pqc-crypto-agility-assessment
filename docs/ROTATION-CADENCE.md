# Rotation cadence as a crypto-agility proxy

Status: counted from 0.18.0, read from coverage from 0.20.0. Collection keeps
the issuance history from 0.17.0, and the sector aggregate carries the cadence
counts from 0.18.0 (T31). The first two field runs showed that the interval
method of 0.18.0 read several certificates for one name as renewals days
apart, and 0.20.0 replaced it; the section "Definition as implemented" gives
both. The thresholds are this project's judgement and have not been
calibrated against an estate whose automation is known (open question 3).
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

## Definition as implemented

`ananke/scoring/cadence.py` computes the metric from a host's issuance history.
A host is one name, because the collector asks crt.sh about the name itself,
not about its subdomains. From 0.20.0 that name is `www.<name>` when the name
in the target list has no current certificate and the www name has one.

### Coverage, from 0.20.0

- **Issuance.** Certificates whose `not_before` falls within one day of each
  other are one issuance, so an RSA and an ECDSA certificate issued together,
  or a precertificate logged apart from its certificate, renew the name once.
- **Coverage.** The union of the validity periods of every certificate naming
  the name: the days on which at least one of them was valid.
- **Renewal.** An issuance that ends after the coverage built so far. One that
  ends inside it is parallel: another server, a CDN or a provider naming the
  same host, already covered by a longer certificate. It changes nothing.
- **Headroom.** For each renewal, the days the coverage still had to run when
  it started. After a gap the headroom is negative, the length of the gap.
- **Late renewal.** One with less than 7 days of headroom and less than a
  quarter of the lifetime of the certificate it took over from. The week is
  what matters for certificates of a month or more. The quarter keeps a
  six-day certificate renewed at half its life, which is how short-lived
  certificates are meant to be renewed, from reading as late.
- **Lapse.** A gap of at least one day in coverage, including one still open
  when the record was collected.
- **Window.** The 730 days before the record was collected. A renewal counts
  when it starts inside the window, a lapse when it ends inside it.

Each name gets one class, decided in this order: no renewal inside the window
(`no_reissuance`); renewed, with a lapse (`lapsed`); at least one late renewal
(`last_minute`); the rest (`ahead`). The aggregate also counts the lapsed
names whose gap began on or after the last ceiling cut before collection, so
behaviour across the 2026-03-15 step can be read once a run holds it.

Per sector the aggregate publishes the names in each class, the names without
a usable history, the median of each renewed name's least headroom, the names
with at least one parallel certificate in the window, and the names whose kept
history was cut inside the window. A sector is published when at least the
minimum number of names have a usable history, the same minimum as the
certificate counts, counted on the names these counts describe. A sector can
therefore publish cadence while its certificate counts stay suppressed, which
is the case when many of its names have no current certificate.

Coverage counts a name as covered while any certificate naming it is valid. A
lapse in one of several parallel streams does not show, and headroom is
measured against the longest-running certificate, so the lapses are a lower
bound and the headroom an upper bound. We judge that the safer error for a
readiness claim: a lapse the aggregate reports happened.

Headroom is counted in days. The ceiling cuts change how often an estate has to
renew, and an estate that renews ahead of expiry keeps its headroom across
them, so a class no longer has to be measured against the ceiling.

### Intervals, 0.18.0 and 0.19.0

The first implementation measured the interval between successive issuances,
divided by the validity ceiling in force at the earlier one, and the
dispersion of the share of each certificate's lifetime used before the next
issuance. It classed names as `short`, `near_ceiling`, `irregular`, `lapsed`
or `no_reissuance`. It assumed that a name carries one certificate at a time.
Many carry several, issued on their own schedules, and their issuances
interleave. In the runs of 22 and 24 December 2026 the sector medians of the
interval came out between 2.9 and 70.3 days, where a client renewing 90-day
certificates renews every 60, and the dispersion of interleaved schedules
reads as irregular renewal whatever each schedule is. An aggregate written by these versions keeps its counts; the
reports of 0.20.0 do not print them, and `pqc-collect --aggregate-only`
recomputes them from the history the store holds.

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
from a compliant one. What keeps the signal is how close each renewal comes to
expiry and whether coverage breaks, where manual processes stay visible. From
0.20.0 those are the measures the classes use.

**The schedule is a natural experiment.** In our judgement, each step down is a
forced change event with a known date, and an estate that cannot automate will
show it at the boundary: late reissuance, expiry gaps, a scramble in the weeks
before each cut-off. Behaviour across the March 2026 step is already in the log,
which makes it the cheapest available evidence of whether an organisation's
change mechanism works. It can be read only if historical records are retained.

## What this metric does not say

- CT records issuance. A renewal in the log shows that a certificate was
  minted, and the endpoint may still serve an older one.
- Cadence indicates a working change mechanism for publicly trusted TLS
  certificates specifically. It says nothing about code-signing keys, embedded
  device certificates, internal PKI, or cryptography at rest.
- How often an estate renews moves with the lifetime ceiling, in March 2026,
  2027 and 2029, so the classes rest on headroom and gaps instead. The week
  and the quarter that make a renewal late are an assumption until they are
  tested on an estate whose automation is known (open question 3).
- Coverage takes any certificate naming the name as covering it. A host served
  by two servers with separate certificates can lapse on one of them, and the
  log alone cannot say which server a visitor reached.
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
repeated. From 0.17.0 the collector keeps them, and from 0.18.0 the aggregate
reads them through the cadence counts alone: one query per host with expired
entries included, every issuance kept once per serial as `not_before`,
`not_after`, `entry_timestamp`, serial and issuing CA id, at most the 500 most
recent per host. The dates come from the metadata surface, so no past
certificate is fetched. A run with `--no-history` keeps none.

## Open questions

1. Observation window length, traded off against crt.sh query cost and against
   the ambiguity of the stagnant class. The implementation uses 730 days, long
   enough to hold two renewals of a certificate at the 398-day ceiling.
2. Whether cadence enters the HNDL score as an input or stays a separate axis.
   In our judgement a separate axis is easier to defend: cadence is capability,
   HNDL is exposure, and averaging them hides the case that matters most, long
   exposure with no change mechanism.
3. Calibration of the bands against an estate whose automation is known, which
   needs a first-party or reference target set.
