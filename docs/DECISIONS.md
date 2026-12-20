# Decisions

Rejected and adopted options, with their reasoning, so a reader can see what
was weighed as well as what was built. Each entry names the condition that
should reopen it. A decision recorded without one turns into a rule nobody
remembers the reason for.

---

## Mass active scanning of third-party estate

Date: 2026-07-28. Status: rejected

**Decision.** No nmap-style sweep, and no mass active probing of any estate the
operator does not control.

**Reasoning.** The legal and reputational risk came from the goal, and a
gentler technique would not have removed it. A single handshake is
defensible. A sweep reads as reconnaissance: "I ran nmap against 500 banks"
and "I performed a standard TLS handshake" describe similar traffic, and only
the first draws a complaint. NIS2-scope and financial entities log and monitor
their perimeter, so a SOC alert would attach to an IP address, with the
author's name on the repository. The signal a sweep could add was low in July
2026: the expected reading, that almost no server negotiates a hybrid group,
can be established from a sample.

**What would change this.** An engagement in which the target authorises active
testing in writing. That is a separate modality with its own ethical basis, and
this decision does not relax for it.

---

## An nmap NSE plugin for hybrid group detection

Date: 2026-07-28. Status: rejected

**Decision.** Do not write one.

**Reasoning.** `ssl-enum-ciphers` does not probe hybrid supported_groups out of
the box. Fixing that means parsing key_share, codepoints and HelloRetryRequest,
which duplicates what OpenSSL 3.5 does in one line, and public PQC scanners
already exist. The effort would go where it returns nothing and would hide the
parts no scanner provides: scoring, provenance and detection content.

**What would change this.** Nothing foreseeable. The capability exists
elsewhere.

---

## Dual licensing in place of a permissive licence

Date: 2026-08-04. Status: adopted, superseding MIT

**Decision.** AGPL-3.0-only, or a commercial licence from the author.

**Reasoning.** The plausible commercial deployment of this work is a network
service, so AGPL section 13 is the clause that operates. The structure keeps
the detection content from entering a consultancy's delivery model without a
commercial conversation. Tags v0.5.0 through v0.7.0 shipped under MIT, and that
grant cannot be revoked; relicensing binds later releases only.

**What would change this.** A distribution partner who cannot accept copyleft
for reasons that survive scrutiny, or a decision to treat the repository as a
portfolio artefact only. Both are commercial calls.

---

## The report generator produces sections computed from data only

Date: 2026-08-05. Status: adopted

**Decision.** Owners, deadlines and recommended sequencing are written by hand
for each engagement.

**Reasoning.** The tool has never seen the organisation, and an owner or a
deadline it generated would claim a confidence the rest of the project avoids.

**What would change this.** A template mechanism in which the operator supplies
their own role mapping as configuration. That would be generation from
operator input, a different claim, and its output would carry provenance
`reported`.

---

## The limitations section is written, fixed, and states the method's scope

Date: 2026-08-05, amended 2026-11-15. Status: adopted

**Decision.** The "what this will not tell you" section is written by hand,
registered in `tests/lint_limitations.py`, and does not shrink with what a
particular run happened to include. It states the scope of the method as
technical facts about what passive observation can and cannot see, and it
carries no commentary about itself. The generated report prints the same list
(0.15.2).

**Reasoning.** A generated version would shrink as an engagement grew more
complete, which is when a reader most needs to know what the number leaves
out. In our judgement these limits describe only what public data can show
about an estate, so publishing them gives nobody a way to evade the count or
the guard.

**What would change this.** A change in what the method can observe, in which
case the section changes with the code and the registry makes the change
explicit. Or a limitation whose publication would help someone evade the count
or the guard: that one would stay out of the published section.

---

## A batch orchestrator for the active probe

Date: 2026-07-28. Status: deferred

**Decision.** The active probe runs as a plain loop over the allowlist.

**Reasoning.** Rate limiting, resumability, atomic writes and an idempotent
per-host store are the right pattern at scale, and the passive collector has
them because its target count needs them. For a dozen allowlisted hosts an
orchestrator adds machinery nothing uses.

**What would change this.** An allowlist large enough that an interrupted run
costs real time to repeat, which would mean a first-party engagement with many
declared `self` hosts.

---

## Citation hosts are admitted in the prose scan only

Date: 2026-11-15. Status: adopted

**Decision.** A short, reviewed list of standards bodies and publishers may
appear as hostnames in committed prose, by exact name, so documents can link
their sources. The structural guard does not consult the list.

**Reasoning.** Until 0.15.3 the prose scan rejected every hostname, so no
document linked a source, and claims about RFCs, papers and vendor features
had to be taken on trust. Admitting the hosts in prose only leaves the strict
path, the one collected data travels, unchanged, and a test pins that each
citation host still fails there. `tests/lint_prose.py` fails on an entry no
document cites, so the list cannot grow into coverage nobody uses.

**What would change this.** A citation host that is also an assessed estate,
which would make naming it in prose ambiguous. At that point the host comes
off the list and the citation moves into a code span.

---

## No web UI or hosted service

Date: 2026-08-05. Status: rejected for now

**Decision.** The tool stays a local command-line pipeline that writes files.

**Reasoning.** A hosted service inverts the data model: raw host-level records
would have to leave the operator's machine, which the current architecture
guarantees never happens. It would also change the licence question, the
threat model and the support burden at once.

**What would change this.** A buyer for whom self-hosting is the blocker, plus a
design in which raw records stay on the buyer's side and only aggregates cross
the boundary. The second condition is mandatory.

---

## The Splunk export carries aggregates only, with no off-switches

Date: 2026-11-29. Status: accepted

**Decision.** `pqc-splunk` exports what `data/aggregates/` holds to an HTTP
Event Collector, one JSON event per count. It never exports a per-host record,
for a first-party estate either. It has no switch that turns certificate
verification off, follows no redirect and retries nothing.

**Reasoning.** Per-host events for a first-party estate were the option a SOC
would find most useful, since they join against its own asset records. They
would also open a second path from the raw store to a network peer, beside a
chart that is gated to first party and never leaves the machine. The aggregate
boundary is the one the repository already enforces, and a client can build
host-level views locally from their own stores, as the cross-check does. A
Splunk app, or a forwarder watching `exports/`, would need install rights on
the receiving side and would turn a reviewed file into a tailed one; HEC needs
a token and a port. A verification switch would be used once in an emergency
and then left on, so a private CA is named by bundle. A retry would send the
token again down a path that has just failed, and the searches de-duplicate a
re-run.

**What would change this.** A client who needs host-level posture in their own
Splunk, under a data flow that keeps the records on their side. That is the
tool running on their machine against their store: a deployment, which no flag
here can replace. For retries: a receiver that routinely sheds load with 429.

---

## Provenance in words in the documents, as a field in the data

Date: 2026-12-20. Status: adopted

**Decision.** No document, header, comment or report in the repository carries
a bracketed provenance or status label. A sentence says where its claim comes
from, with the command, the file or the source next to it. The `provenance`
field stays in every output record and export event, and the README lists its
values.

**Reasoning.** The labels came from the author's working notes, where they mark
how far a claim has been checked. In a public repository they asked readers to
trust a tag they could not check, and the report a client reads opened with a
legend for decoding them. A sentence such as "has not run against a live
indexer (T29)" says the same thing and gives the reader the item to follow.
The field is data: searches, dashboards and downstream tools read it, and a
composite value still inherits the weakest provenance of its inputs.
`ENGINEERING.md` §14 records this as a deviation from §4 of the standard.

**What would change this.** A reader who needs the provenance of a claim in the
documents in machine-readable form. That would be a field in a data file next
to the document, and the prose would stay as it is.
