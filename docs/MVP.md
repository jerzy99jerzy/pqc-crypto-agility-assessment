# Release criteria

Project codename: ANANKE.

Version 1.3, 2026-12-20: the criteria are stated without bracketed labels, and
the provenance criterion names the record field and the prose rule of 0.16.1.
Version 1.2 (2026-11-29): MVP-B and MVP-C record the Splunk export, which
exists and has not met a live indexer. Version 1.1 (2026-11-15) met MVP-A with
the README's own-infrastructure claim narrowed, noted the partial field run
under MVP-B, and stopped the commercial note contradicting the distance
estimate above it.

`TODO.md` states what is not done. This file states what *finished* means, a
question that went unanswered for eight sprints. Without it every sprint can be
justified as the next one: a codebase always yields another defect, and
reviewing your own tree is more comfortable than acquiring the access that
blocks progress.

Three audiences are plausible for this artefact, and each needs a different
product, with its own definition of done, distance and blockers. **Pick one
before starting the next sprint.** MVP-A is met (0.15.3). MVP-B waits on real
input, which no engineering produces, and MVP-C on validation work that access
no longer blocks.

---

## MVP-A: portfolio artefact

**Audience.** A technical reader assessing method and discipline: a hiring
panel, a conference committee, a peer reviewing the approach.

**What it has to prove.** That the author can build a measurement instrument and
state its limits. The headline number does not matter to this audience; the
provenance field, the disclosure guard and the "will not tell you" section do.

**Definition of done.**

- [x] Passive collection pipeline with an idempotent store and atomic writes.
- [x] Scope statement enforced in executable code, not prose, with regression
      tests for each defect found in it.
- [x] A provenance value on every output record, including the capability
      thresholds. Since 0.16.1 the documents state their sources in the
      sentence, with no bracketed labels.
- [x] Detection content published with a validation-status table that says what
      has and has not run against live data.
- [x] Packaging, CI, coverage floor, changelog, license.
- [x] Security policy, threat model, and a component view a reader can enter
      from (sprint 10).
- [x] Every claim in `README.md` backed by something in the tree (0.15.3). The
      own-infrastructure claim was narrowed: the README states that no `self`
      host is declared and that the active modality has run against reference
      implementations only.

**Distance.** Met in 0.15.3, with the claim narrowed rather than backed. T2
restores the stronger claim and reverts the narrowing.

**Explicitly out of scope.** Live data. A published figure. Anything requiring a
tenant, credentials or a customer.

---

## MVP-B: paid discovery engagement

**Audience.** A NIS2 or DORA-scope organisation buying an inventory assessment
against the 2026 identification milestone.

**What it has to prove.** That the pipeline produces a defensible number about a
real estate, and that the method survives someone else's scrutiny of how the
number was reached.

**Definition of done.**

- [ ] Sector classification driven by an authoritative register rather than the
      `contains:` keyword heuristics currently in `config/classification.yaml`,
      with the collision counter reporting zero cross-sector collisions on the
      real target set (T7).
- [ ] One complete end-to-end run over a real target set, from ranking through
      selection manifest to sector aggregates, with the raw store retained
      locally and only aggregates committed. A partial run exists (2026-08-06,
      one sector of nine, `docs/FIELD-RUN.md`); completing it is T23, after
      T20.
- [~] `docs/report.md` generated from that run and readable by a non-technical
      risk owner without a walkthrough. The decision layer and the HTML
      rendering exist (sprint 11); a real target set does not yet.
- [x] An input path for an operator's own certificate estate, offline, so a
      client engagement is not blocked on public data (sprint 9).
- [ ] The active modality demonstrated against at least one host under the
      operator's control (T2, shared with MVP-A).
- [ ] A stated position on what the engagement does *not* deliver, in the
      contract rather than only in the repository.

**Distance.** Two to three sprints of repository work, as an estimate. The
gating item is register data for T7, which is free to obtain and tedious to
normalise.

**The real gap.** Nothing in the repository produces a client-facing deliverable
beyond `docs/report.md` and, since 0.16.0, the same aggregates as events in the
client's own Splunk, and neither has been generated from real input. This is
the only item on the list that cannot be unblocked with money or access.

---

## MVP-C: subscribable detection content

**Audience.** A security operations team with a detection budget and no
PQC-native content to deploy.

**What it has to prove.** That the rules run in the buyer's stack, unmodified,
and return sensible results on real telemetry. None of the content has run on
real telemetry yet.

**Definition of done.**

- [ ] Every KQL and SPL query validated against a live instance with `getschema`
      or a sample event, and its row in `detection/README.md` updated to say
      when and where it ran (T4).
- [ ] Zeek codepoint spelling for `0x11EC` confirmed on a real sensor build, and
      the unused branch pruned from the rule (T5).
- [ ] Each Sigma rule compiled to at least one concrete backend via `sigma
      convert`, with the output committed, because a SOC deploys the converted
      query.
- [~] The assessment beside the telemetry: `pqc-splunk` exports the aggregates
      as events, with a dashboard and two searches over them (0.16.0). None of
      it has run against a live indexer (T29).
- [ ] Versioning and a maintenance commitment stated, since an unmaintained
      ruleset is a one-off download.

**Distance.** Revised, in our judgement: expressible in sprints, which it was
not when this file was written. T4 was an access problem and is not one any
more (T15: dev instances of both Splunk and Sentinel are obtainable through
existing vendor relationships), and T5 is a container and a pcap. What remains
is work: write the content, stand the instances up once, validate everything in
a single session, and add the backend compile step.

**Commercial note.** In our judgement the highest-margin of the three paths,
because maintained content sells repeatedly without per-engagement work.

---

## Blocker cost table

Prices come from vendor pages checked on 2026-08-04 and will drift.

| Blocker | Cost of entry | Nature |
|---|---|---|
| T1 OpenSSL 3.5 client | none | lab work; available via package manager or container image |
| T5 Zeek sensor build | none | lab work; official container image, accepts a pcap from T1 |
| T2 operator-owned host | domain registration, plus optionally a small VPS | purchase, trivial |
| T3 Censys enrichment | credit package, minimum around USD 100; the free tier exposes lookup endpoints only, not search | purchase |
| T4 Microsoft tenant | none inside a 30-day E5 trial; the free developer sandbox now requires a paid Visual Studio standard subscription | time-boxed access |

T1 and T5 are paired: a handshake captured from the operator's own client feeds
the sensor, which resolves the codepoint question and gives one detection rule
its first run on real data. The pair is the cheapest progress available, and it
needs nobody's permission.

---

## Integrations not tracked in `TODO.md`

Four gaps that were not tracked when this file was written:

1. **Sigma backend compilation.** The rules parse; there is no evidence they
   convert to a deployable query for any specific SIEM. Gating for MVP-C, and
   tracked since as T16.
2. **Ranking snapshot identity.** Reproducibility needs the Tranco list
   identifier recorded, not a filename.
3. **Certificate Transparency redundancy.** `crt.sh` is a single free community
   service and the only inlet of the passive layer. Acceptable for MVP-A,
   a single point of failure for MVP-B.
4. **Client deliverable format.** See MVP-B above.

---

## How to use this file

Amend it when a criterion is met, in the same commit that meets it. A criterion
that moves because it turned out to be inconvenient is recorded as a scope
change with its reason, and never edited quietly.
