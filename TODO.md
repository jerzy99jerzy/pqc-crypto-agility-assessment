# TODO

The single source of truth for what is not done. `docs/METHODOLOGY.md` keeps the
reasoning, this file keeps the state. Which subset of these items makes a
finished product is a different question, answered in `docs/MVP.md`.

Status legend:
- `blocked-external` cannot proceed without a resource that does not exist in
  any build environment used so far (a specific OpenSSL, live tenant, API
  credentials, an owned domain). Not a coding task.
- `ready` can be done in-repo now.
- `decision` needs a human choice, not engineering.

Each open item states an acceptance test, so "done" is not a matter of opinion.
Finished items move to the list at the end with the release they landed in.

---

## Defects and gaps that affect the numbers

### T21 Sensitivity of classification rule order
- Status: `ready`; the code is in 0.18.0, and the committed manifest lacks the
  ranges until a run adds them
- First match wins, and on a sector of 8 hosts one colliding domain is 12.5% of
  the denominator, so rule order in `config/classification.yaml` is a free
  parameter that moves published counts. From 0.18.0 `pqc-select` writes each
  sector's count with its rules last and first, and `pqc-select --ranges-from`
  adds them to a manifest written before.
- Acceptance test: the selection manifest reports, per sector, the count range
  across all orderings of the colliding rules, and the report prints it next to
  the count.

### T7 Replace classification heuristics with authoritative registers
- Status: `ready`; the mechanism is in 0.19.0, the first seed is a draft
- The `contains:` keyword rules in `config/classification.yaml` are crude by
  admission. From 0.19.0 `pqc-select --seed` takes named entities per sector,
  each sector citing its frame, and refuses a domain listed in two sectors. The
  first seed names its frames by register where one was at hand (KNF, PIU,
  NCCert, ULC) and by a named group of operators elsewhere; healthcare, telecom
  and public administration still lack a register entry by entity.
- Acceptance test: every sector of the published seed cites a register, each
  entity traceable to an entry in it, and the bias note in the manifest
  describing the seed's lean to the largest entities.

### T34 Export the selection method to Splunk
- Status: `ready` after T29
- A seed manifest exports through the fields named for a ranking:
  `ranking_file` carries the seed's file name and `ranking_sha256_prefix` its
  hash. The values are right and the names are not, and renaming them changes
  the contract `ananke-splunk/1`, which T29 reads first.
- Acceptance test: `selection_method` and neutral field names in the next
  contract version, with the pinned field set and `docs/SPLUNK.md` updated
  together.

### T35 Reword the label in the classification rules with the next manifest
- Status: `ready` with the commit of the first seed run's manifest
- `config/classification.yaml` keeps one bracketed label in a comment because
  the committed manifest pins the file by SHA-256. The commit that replaces
  that manifest ends the exemption, and the lint then fails on the label.
- Acceptance test: that commit rewords the comment, and
  `test_the_committed_ruleset_still_matches_the_manifest_hash` goes with it.

## Blocked on external resources

### T1 Active handshake success path, live execution
- Status: `blocked-external`
- Blocker, as reported on 2026-08-06: no OpenSSL 3.5 client in any environment
  used to build this. The probe refuses to run below 3.5.
- Done in sprint 4: output parser split from the subprocess call and tested
  against synthetic transcripts (`tests/test_handshake.py`), so a real result
  will be read correctly once a 3.5 client exists.
- Acceptance test: `make handshake` against `cloudflare.com` returns a record
  with `pqc_hybrid_negotiated: true` and `openssl_returncode: 0`, and the record
  is committed where `lint-disclosure` can check it.
- Conflict to resolve first: the record names the allowlisted hosts it probed,
  and `tests/lint_disclosure.py` walks every file under `data/aggregates/` with
  the structural guard, which rejects the `host` key. Committing the record
  there turns the gate red (probed 2026-11-15). Either the lint admits
  allowlisted hosts in that one file, or the record lives elsewhere.
- Fixtures in `tests/fixtures/` are synthetic and say so in their docstring.
  They are no evidence about any host.

### T2 Declare operator-owned infrastructure under `self`
- Status: `blocked-external`
- Blocker: needs a domain the operator controls and is authorised to test.
- Until then Modality B demonstrates the method against reference
  implementations only, and the README says so in the Modalities section.
- Acceptance test: `config/reference_hosts.yaml` lists at least one `self`
  host, `make handshake` produces a record for it, and it appears in the
  report's active section.
- Privacy note: this repository is public, so naming own infrastructure here
  publishes it. `lint_disclosure` will not block it, because it admits
  allowlisted hosts.

### T3 Censys / Shodan passive enrichment
- Status: `blocked-external`
- Blocker: needs API credentials and a live test. The platform API surfaces
  changed in the year before sprint 1, and a client written from memory would
  put unverified schema assumptions into the repository.
- Acceptance test: a source class with a recorded live response fixture,
  adding served-chain and non-443 TLS dimensions the CT logs do not carry, and
  passing the disclosure guard on its aggregate output.

### T5 Verify Zeek codepoint spelling for 0x11EC on the target sensor build
- Status: `blocked-external`
- Blocker: needs the actual Zeek build in the target environment. Pairs with
  T1: a handshake captured from the operator's own client feeds the sensor.
- Acceptance test: confirm whether the sensor logs `X25519MLKEM768` or
  `unknown-4588`, and prune the unused branch from
  `detection/sigma/zeek_tls_pqc_hybrid_negotiated.yml`.

### T11 Inventory import (CMDB or OT scanner export)
- Status: `blocked-external`
- Blocker: no sample of a real export. A schema designed without one is a guess
  about somebody else's tool, and the mapping is the entire problem.
- Sprint 9 built the seam this plugs into, so the work is a new source class
  rather than a change to the collector.
- Acceptance test: one real export file parses into `CertRecord` values, with
  every unrecognised algorithm resolving to `None` rather than `False` (the
  sprint 6 failure mode, on a new input).

### T33 Calibrate the cadence thresholds
- Status: `blocked-external` (needs an estate whose automation is known)
- The class boundaries in `ananke/scoring/cadence.py` (a renewal is late with
  under 7 days of headroom and under a quarter of the lifetime it took over, a
  lapse of one day, a window of 730 days) are this project's judgement. Nothing has tested them on names whose renewal process
  is known.
- Acceptance test: a reference set of names with a documented renewal process,
  automated and manual, classified by the tool, the confusion counted, and the
  thresholds kept or moved with the result recorded in
  `docs/ROTATION-CADENCE.md`.

## Ready to do in-repo

### T4 Verify Defender, Sentinel and Resource Graph schema against a live tenant
- Status: `ready` (unblocked by T15)
- The KQL columns come from Microsoft documentation and have not run against a
  tenant. Scope: `DeviceTvmCertificateInfo`, `DeviceTvmSoftwareInventory`,
  Application Gateway access log field naming, Resource Graph key properties.
- Acceptance test: each query run once with `getschema` (or a sample event) in
  a real tenant, and its validation-status row in `detection/README.md`
  rewritten to say when and where it ran.

### T15 Vendor dev instances: Splunk and Azure Sentinel
- Status: `ready` (was the blocker behind T4 and half of MVP-C)
- Both are obtainable through existing vendor relationships, with no purchase
  or trial.
- Sequence: write the detection content first, stand both instances up once,
  and validate everything in a single session. Validating piecemeal means
  writing each query twice.
- Acceptance test: every row in `detection/README.md` whose field names come
  from documentation is rewritten to record the live run and the command that
  produced it (`getschema` for KQL, `| fieldsummary` or a sample event for SPL).
  A row that cannot be validated says why. The same session records what each
  scheduled query costs at real telemetry volume.

### T29 Run the Splunk export against a live indexer
- Status: `ready` (needs a Splunk the maintainer runs, not a client's; can
  share the T15 session)
- Everything on the receiving side of `pqc-splunk` rests on Splunk's
  documentation: field extraction under the default `KV_MODE`, whether the
  health endpoint answers without a token, how the dashboard renders, what its
  searches cost. The committed aggregates export two events and no sector, so
  the run needs a first-party estate, the synthetic fixture included, to
  exercise the sector, score and key sourcetypes.
- Acceptance test: one export sent with `--check`, `--out` and `--send-file`
  to a token limited to one index; `| stats count by sourcetype` over that
  index equals the per-sourcetype count in the reviewed file; `| fieldsummary`
  per sourcetype lists every field of the contract table in `docs/SPLUNK.md`;
  the dashboard pasted unchanged, every panel rendering, with the number of
  searches dispatched on open observed; the `--check` answer recorded. Each
  Splunk-side statement in `docs/SPLUNK.md` and `detection/README.md` is then
  rewritten to record the live run and the command behind it, or says why it
  could not be checked.

### T16 Sigma to backend compilation
- Status: `ready`
- The rules parse; nothing shows they convert to a deployable query for any
  named target. For the content-pack path this gates release.
- Acceptance test: `sigma convert` produces committed output for at least one
  concrete backend per rule, and CI regenerates it so it cannot drift from the
  rule it came from.

### T18 Offline keystore parsing
- Status: `ready`
- `pqc-keys` reads an export from a managed key service. The other half of the
  at-rest estate lives in keystores on disk: PKCS#12, JKS, and PEM private key
  files next to the certificates the offline source already reads. It needs no
  access to the client's key management.
- Acceptance test: a PKCS#12 bundle yields the same counters as the equivalent
  KMS export, an unparseable or password-protected file is recorded as an error
  rather than dropped, and no alias or friendly name reaches the output.

### T23 Complete the field run across every selected sector
- Status: `ready`
- The 2026-08-06 run produced records for education only, one sector of nine.
  From 0.17.0 a run keeps each host's issuance history by default, which the
  cadence counts read from 0.18.0, and a rerun asks again for every host the
  previous run did not collect.
- Acceptance test: all selected sectors collected under `tee`, the log kept
  under `runs/`, and the run recorded in `docs/FIELD-RUN.md` with the same
  structure as the first.

### T24 Characterise crt.sh failure modes from a captured log
- Status: `ready` after T23; `pqc-runlog` (0.18.0) counts the classes
- The first run's errors were not captured, so they are known to have happened
  and not known to have been rate limiting, timeouts, 5xx or a mixture.
- Acceptance test: `docs/FIELD-RUN.md` gives counts per failure class from a
  captured log, and the retry ladder in `crtsh.py` is checked against them.

### T26 Render the key inventory and the estate cross-check in the report
- Status: `ready`
- `pqc-keys` and `pqc-crosscheck` write guarded counts to `data/aggregates/`,
  and neither report format reads them.
- Acceptance test: both reports render the two outputs when present and state
  "not present" when absent, and a test covers each case.

### T30 Export the two new host counts to Splunk
- Status: `ready`
- From 0.17.0 the sector aggregate counts `hosts_without_certificate` and
  `hosts_not_collected`, and the `ananke:sector` event carries neither, because
  the contract `ananke-splunk/1` was pinned before they existed and the lab
  readings of T29 are taken against it.
- Acceptance test: both counts in the `ananke:sector` event, the contract table
  in `docs/SPLUNK.md` and the pinned field set in `tests/test_sprint16.py`
  updated together, and the dashboard's sector table showing them.

### T32 Export the cadence counts to Splunk
- Status: `ready` after T29
- From 0.18.0 the sector aggregate carries a cadence block, and no export event
  carries it, for the reason T30 gives: the contract `ananke-splunk/1` and the
  lab readings of T29 were fixed before it existed.
- Acceptance test: an event per published cadence sector under a contract
  version that says what changed, the contract table in `docs/SPLUNK.md` and the
  pinned field sets updated together, and a dashboard panel that shows the
  classes with their denominator.

### T27 Make the architecture block index executable
- Status: `ready`
- The README diagram stayed as drawn in 0.6.0 while sprints 9 to 13 added the
  source seam, the HTML renderer, the cross-check and the key inventory.
  Nothing checks that every module is named in the block index of
  `docs/ARCHITECTURE.md`.
- Acceptance test: `make verify` fails when a module under `ananke/` has no row
  in the block index, or a row names a module that no longer exists.

## Decisions (human, not engineering)

### T13 Portfolio-level licence rationale
- Status: `decision`
- Three repositories, three licences: MIT, Apache-2.0, and AGPL-3.0 plus
  commercial here. Each is defensible alone, and nowhere is it written why they
  differ.
- It needs one paragraph in `LICENSING.md`, or a decision to converge.

### T28 Converge with the portfolio standard, or keep the departures
- Status: `decision`
- `ENGINEERING.md` section 14 lists five places this repository departs from
  the standard it carries: rebase merge where the standard squashes,
  `enforce_admins` where it keeps the bypass, three-segment versions where the
  sibling repositories use four, three gate targets it does not run, and, since
  0.16.1, provenance kept as a record field with no labels in the prose.
- Each is defensible here; the standard asks for one scheme across
  repositories, and a reader of two of them sees two.
- Acceptance test: each row of section 14 either removed, with the repository
  changed to match, or marked as kept with the date of the decision.

---

## Done

- Cadence read from coverage: a renewal is a certificate that runs past every
  earlier one, the headroom it left and the gaps in coverage decide the class,
  and a certificate that ends inside coverage counts as parallel; the reports
  do not print cadence from the interval method (0.20.0)
- The www name: a name with no current certificate is asked for again as
  `www.<name>`, the record says which name it read, and the aggregate counts
  the hosts read that way (0.20.0)
- Cadence: each name with an issuance history is classed by how its
  certificates were renewed over 730 days, with intervals measured against the
  validity ceiling in force at each issuance, and each sector publishes the
  classes under the minimum counted on the names with a history (T31, 0.18.0)
- Collection status: a host the run failed to read is counted as not collected,
  apart from a host with no current certificate in CT; crt.sh answers that are
  not a list raise; a rerun asks again for hosts not collected. Issuance
  history kept per host for the cadence metric (T20, 0.17.0)
- Public prose: documents, detection headers, comments and both report formats
  say where a claim comes from in the sentence, with no bracketed labels; the
  prose lint fails on one anywhere in the tree, and a test holds the README's
  provenance values to the values the code emits (0.16.1)
- Splunk export: the committed aggregates as HEC events under the contract
  `ananke-splunk/1`, every event guarded alone, a review file re-guarded before
  it is sent, verified https only, and a dashboard with two searches over the
  export (0.16.0)
- Portfolio standard: `ENGINEERING.md` 1.5 with this repository's departures in
  section 14, a pull request template, dependabot for action pins, `CLAUDE.md`
  with the push rule, and the README's documentation, security and author
  sections (0.15.8)
- Layout check on a checkout without `.git`: `.gitignore` read directly when git
  does not know the tree; `make verify` green on a tracked-file copy (T22,
  0.15.7)
- Certificate fingerprints rejected by value in any position, in the structural
  guard, the prose scan and the HTML report's embedded data (T25, 0.15.6)
- One suppression threshold per run: selection records it, aggregation and
  scoring read it and fail on a different value without a recorded reason,
  counted on hosts with a certificate; committed aggregate re-derived (T19,
  0.15.5)
- Prose lint in `make verify`: em-dashes, label vocabulary, unused allowlist
  entries; disclosure scan over every tracked document (0.15.4)
- Generated report prints the shared limitations list, checked against the
  README registry; builder docstring states the raw-store read;
  `ananke.__version__` read from the distribution (0.15.2)
- Layout check exemption derived from gitignore in both directions (0.15.1)
- First real field run recorded; competitive review; cadence proposal (0.15.0)
- Layout check: map against the tree, exemptions derived (0.14.1 to 0.14.3)
- IPv6 literals closed in both guards; byte-string values no longer bypass the
  structural walk; ruff and mypy in the gate (T14, 0.14.0)
- At-rest key inventory as a `reported` source, two clocks, no-expiry counter;
  README at-rest claim corrected to four layers (T17, 0.13.0); limitations
  registry in `make verify` (0.13.1)
- Cross-check of a reported estate against its public CT footprint (T12,
  0.12.0); SPL detection pack with a structural discipline lint (0.12.0)
- Configurable milestone, decision layer in the aggregate, HTML report through
  the same guard (0.11.0); quasi-identifier rule for the chart (A7, 0.11.1)
- Single `ananke` namespace, `SECURITY.md`, threat model, architecture document,
  `pqc-fixture` with adversarial estates (0.10.0); sector label and SAN length
  fixes (0.10.2)
- Source seam: `CrtShSource` and `LocalPemSource`, `reported` provenance,
  suppression relaxed only for first-party estates (0.9.0)
- Disclosure guard boundary defect closed; filename allowlist derived from
  `git ls-files` (0.8.0)
- Dual licence, AGPL-3.0-only or commercial; tags v0.5.0 to v0.7.0 remain MIT
  (T10, after 0.7.0)
- NSS 3.118 and LibreSSL thresholds from primary sources; sourced-negative path
  (T6, 0.7.0)
- Correctness review of the 0.5.0 tree: F1, F2, F3 (0.6.0)
- Packaging with console scripts and a coverage floor in CI (T8, T9, sprint 5);
  handshake parser tested against synthetic transcripts (sprint 4)
- Passive CT collection, HNDL scoring, Sigma and KQL pack, selection manifest,
  executable disclosure guard, report generator (sprints 1 to 3)
