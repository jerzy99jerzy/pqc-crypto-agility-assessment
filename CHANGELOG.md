# Changelog

All notable changes to this project are documented here.
Format based on Keep a Changelog; this project uses semantic versioning.

## [0.20.0] - 2026-12-27

Cadence is read from coverage, and a host whose name has no current
certificate is read on its www name. The committed aggregate holds no cadence
block and no host read on www, so no committed count changed.

### Fixed
- **Cadence read several certificates for one name as renewals days apart.**
  From 0.18.0 the module measured the interval between successive issuances
  and assumed that a name carries one certificate at a time. Many carry
  several, for different servers, from a CDN or from a hosting provider, each
  on its own schedule, and their issuances interleave. In the runs of 22 and
  24 December 2026 the sector medians of the interval came out between 2.9 and
  70.3 days, where a client renewing 90-day certificates renews every 60, and
  the dispersion of interleaved schedules read as irregular renewal. Every
  history in the tests had one stream per name. Cadence is now read from
  coverage: a renewal is a certificate that runs past every earlier one, its
  headroom is the time the earlier coverage still had to run, and a
  certificate that ends inside coverage is parallel and changes nothing
  (`docs/METHODOLOGY.md` 9.11).
- **A site served on its www name alone counted as a host without a
  certificate.** A target list names an organisation by its domain. In the
  seed run of 2026-12-24, 77 of the 259 hosts collected had no current
  certificate on the name listed, and a count of the store on 2026-12-27 found
  that for 38 of them the last certificate naming it had expired more than a
  year earlier, or none had ever been logged. When the name has no current
  certificate, the collector now asks for `www.<name>` and reads that name if
  it has one (`docs/METHODOLOGY.md` 3).

### Changed
- Cadence classes are `ahead`, `last_minute`, `lapsed` and `no_reissuance`. A
  renewal is late with less than 7 days of headroom and less than a quarter of
  the lifetime of the certificate it took over from, so a six-day certificate
  renewed at half its life is not late. Per sector the aggregate publishes the
  classes, the median of each renewed name's least headroom and the names with
  parallel certificates, in place of the interval medians and the dispersion,
  and the definition records `"method": "coverage"`.
- Each crt.sh record carries `identity`, the name its certificates and history
  were read from, and `names_queried`. A failed www query leaves the host not
  collected, so the next pass asks again, and `pqc-runlog` counts it with the
  searches. `--no-www-fallback` turns the second query off. The aggregate
  counts `hosts_measured_on_www` per sector among the hosts with a
  certificate, and both reports print it.
- Neither report prints the cadence counts of an aggregate written by 0.18.0
  or 0.19.0. Both say that `pqc-collect --aggregate-only` recomputes them from
  the history the store already holds.

### Known limits
- Coverage counts a name as covered while any certificate naming it is valid,
  so a lapse in one of several parallel streams does not show: the lapses are
  a lower bound and the headroom an upper bound.
- The week and the quarter that make a renewal late are this project's
  judgement and have not been calibrated (T33).
- The www query runs one way. A target listed as `www.<name>` with no current
  certificate is not asked for as the bare name.
- The Splunk contract `ananke-splunk/1` is unchanged, and neither the cadence
  block nor the new host count is exported (T32, T30).

### Verified
- `make verify` clean: 502 passed, coverage 87.60% (0.19.0: 486 passed,
  87.20%).
- All 16 tests in `tests/test_sprint20.py` fail against 0.19.0.
- `docs/report.md` regenerated from the committed aggregates; only its date
  changed.

## [0.19.0] - 2026-12-23

A sample can come from a seed list of named entities instead of a ranking read
by keywords. No committed count changed.

### Added
- `pqc-select --seed`. A seed lists entities per sector, one main domain each,
  and every sector cites the frame its entities were taken from: a public
  register or a named group of operators. Sectors come from the frame, so no
  rule order moves a count, and the manifest records each sector's range as its
  count. The seed names organisations and is git-ignored like the targets file;
  the manifest records its SHA-256, the counts and the frame names, and no
  domain, entity name or URL. A seed is refused, and nothing is written, when a
  domain is malformed or listed in two sectors, a sector label is not a plain
  token, a sector cites no frame or one that is not defined, or the seed's
  minimum disagrees with `--min-bucket`. `config/seed.example.yaml` shows the
  format.
- Horizons for four sectors of the National Cybersecurity System Act the
  ranking never produced: `digital_infrastructure` 15 years, `transport` and
  `water` 10, `postal` 5. They are assumptions set by analogy with the sectors
  already weighted, and `weights.yaml` says so beside them.
- The report describes a seed selection by its frames and the sectors citing
  each, in the order of the sector table, with the seed's bias note. `pqc-select --ranges-from` leaves a seed
  manifest as it is.

### Fixed
- `tests/lint_prose.py` read the selection manifest from the working tree, so
  a collection run that wrote its own manifest ended the exemption of
  `config/classification.yaml` before anything was committed, and the lint
  failed on that file's comment, a line the run never touched. It reads the
  manifest committed at HEAD; a checkout without `.git` reads the working tree
  as before.

### Known limits
- The first seed is a draft. Several sectors cite a named group of operators
  rather than a register entry by entity (T7).
- The commit that replaces the selection manifest ends the exemption above and
  has to reword the label in `config/classification.yaml` (T35).
- A seed selection exports to Splunk through the fields named for a ranking:
  `ranking_file` carries the seed's name. Renaming them waits for the next
  contract version (T34), so the lab readings of T29 stay valid.
- A seed leans to the largest and best-known entities of each sector, the
  opposite of a ranking's lean to popular consumer sites; the manifest and
  `docs/METHODOLOGY.md` 2.1 say so.

### Verified
- `make verify` clean: 486 passed, coverage 87.20% (0.18.0: 470 passed,
  86.79%).
- All 16 tests in `tests/test_sprint19.py` fail against 0.18.0.
- `docs/report.md` regenerated from the committed aggregates; only its date
  changed.

## [0.18.0] - 2026-12-22

The aggregate counts names by how their certificates are renewed, a run's logs
can be counted by failure class, and the selection manifest records how far
rule order moves each sector. No committed count changed.

### Fixed
- **A connection that broke while crt.sh's answer was read failed its host
  without a retry.** The retry loop caught HTTP error statuses, failures to
  connect and timeouts. A body cut short raised `IncompleteRead`, and a reset
  during the read raised from the socket, and neither was caught, so the host
  was written as not collected after one attempt. A history query for a busy
  name, the largest answer the client asks for and the default since 0.17.0, is
  the one most exposed. Every `OSError` and `http.client.HTTPException` is
  retried now (`docs/METHODOLOGY.md` 9.10).

### Added
- Cadence (T31). `ananke/scoring/cadence.py` classes each name with an issuance
  history by how its certificates were renewed over the 730 days before
  collection: `short`, `near_ceiling`, `irregular`, `lapsed` or
  `no_reissuance`. The interval is measured against the validity ceiling in
  force when the earlier certificate was issued (398 days to 2026-03-14, 200
  from 2026-03-15, then 100 and 47 on the SC-081v3 schedule), and dispersion
  against the lifetime of the certificate replaced, so the March 2026 cut does
  not read as change in an estate. Certificates issued within a day of each
  other count as one renewal. The sector aggregate gains a `cadence` block:
  names per class, names without a usable history, medians, and the lapsed
  names whose lapse began after the last ceiling cut. It is published under the
  same minimum, counted on the names with a history, so a sector can publish
  cadence while its certificate counts stay suppressed. The guard checks the
  block like the rest of the aggregate.
- `pqc-runlog` (T24). Reads a run's logs and the store and counts retried
  requests by class (rate limiting, each 5xx status, timeouts, broken
  connections, DNS, TLS, empty or malformed answers), how far up the retry
  ladder each host climbed, and what the hosts still not collected failed on.
  It prints no host name, and its output passes the host-identifier check
  before it is shown.
- Rule-order ranges (T21). `pqc-select` writes each sector's count with its
  rules last and first, and the sectors whose side of the minimum depends on
  the order. `pqc-select --ranges-from config/targets.yaml` adds them to a
  manifest written before 0.18.0, and refuses when the rules file is not the
  one the manifest pins or the target list does not hold its counts.
- `pqc-collect --timeout` sets how long the client waits for one answer
  (default 45 seconds).
- Both report formats print the cadence classes per published sector, and the
  markdown report prints the range across rule orders next to each sector's
  count.

### Known limits
- The class boundaries are this project's judgement, not yet calibrated
  against an estate whose automation is known (T33).
- No Splunk event carries the cadence counts (T32); the contract
  `ananke-splunk/1` stays as it is for the lab readings of T29.
- The committed aggregate and selection manifest predate this release, so the
  report says that neither holds cadence or ranges yet. The next field run
  adds both (T23).

### Verified
- `make verify` clean: 470 passed, coverage 86.79% (0.17.0: 436 passed,
  83.70%).
- All 34 tests in `tests/test_sprint18.py` fail against 0.17.0.
- `docs/report.md` regenerated: the selection section and a new cadence
  subsection each say that the committed files predate this release.

## [0.17.0] - 2026-12-20

A host the run failed to read is counted apart from a host without a
certificate, and the collector keeps each host's issuance history for the
cadence metric. No committed aggregate changed.

### Fixed
- **A failed crt.sh query read as a host without a certificate.** The aggregate
  had `hosts_observed` and `hosts_with_certificate` and nothing between them, so
  a host whose query failed after its retries counted like a host for which CT
  holds no certificate. On the 2026-08-06 run nine of twelve education hosts
  sat in that gap (T20). Each host record now carries `collection_status`, and
  each sector counts `hosts_without_certificate` and `hosts_not_collected`. The
  three counts add up to `hosts_observed`, and the minimum bucket still counts
  hosts with a certificate only. A record written by an earlier version is read
  as not collected when it holds errors and no parsed certificate.
- **An empty or non-JSON answer from crt.sh came back as an empty list.** Under
  load crt.sh can answer with an HTML error page, or with nothing, and a status
  of 200. `search` returned `[]` for both, so the record carried no error at
  all. Both, and JSON that is not a list, now raise `CrtShResponseError`, and
  the host is marked not collected.
- **A rerun skipped every failed host for seven days.** Store freshness read the
  file's age alone, so a host written with an error stayed fresh for the whole
  TTL and no rerun could close the gap. A record marked not collected is never
  fresh.
- **A supplied file with no readable certificate counted as a host without
  one.** `LocalPemSource` marks such a record not collected, with the reason.

### Added
- Issuance history. One query per host returns expired entries as well. The
  collector fetches only the current ones, as before, and stores every issuance
  once per serial as `not_before`, `not_after`, `entry_timestamp`, serial and
  issuing CA id, the 500 most recent per host (`--history-limit`). The cadence
  metric (T31) reads these dates, so no past certificate is fetched.
  `--no-history` restores the query of 0.16.1: current entries only, and no
  history. The history stays in the raw store.
- The collection log ends with the number of hosts written and the number not
  collected.
- Both report formats show, per sector, the hosts without a certificate and the
  hosts not collected. The markdown report prints "not recorded" for an
  aggregate written before this release.

### Known limits
- The `ananke:sector` export event carries neither new count. The contract
  `ananke-splunk/1` and the lab readings of T29 stay as they are until T30.
- Nothing computes the cadence metric yet (T31).
- The 2026-08-06 aggregate predates the split and keeps one number.

### Verified
- `make verify` clean: 436 passed, coverage 83.70% (0.16.1: 419 passed,
  82.86%).
- All 17 tests in `tests/test_sprint17.py` fail against 0.16.1.
- `docs/report.md` regenerated and unchanged, because no committed sector
  clears the minimum.

## [0.16.1] - 2026-12-20

The documents say where each claim comes from in the sentence that carries it.
No committed aggregate changed. The report's wording changed, and three notes
the generators write into future artefacts are reworded: the selection bias
note, the capability caveats and the scoring provenance note.

### Fixed
- **A public repository carried the register of private working notes.** 128
  bracketed provenance and status labels stood in 15 of 21 markdown files,
  twelve more in the headers of eleven SPL, KQL and dashboard files, and the
  report a client reads opened with a legend for decoding them and put one in
  the heading of each data section. A label asked the reader to trust a tag the
  reader could not check. Every document, header and comment now says what a
  claim rests on: the command that produced the number, the document it was
  read from, or that it has not run against live data yet, with the TODO item
  that will run it. The `provenance` field in output records and export events
  is unchanged.
- **The README listed six provenance values, and the code emits seven.**
  `not_applicable`, the value BoringSSL's capability threshold carries, was in
  no document. The README's Provenance field section lists all seven, and
  `test_the_readme_lists_the_provenance_values_the_code_emits` holds the list
  to the values the code and its configuration emit.
- **Both report formats printed provenance as labels.** The markdown report's
  legend and its labelled headings give way to one sentence at the top and a
  sentence in each data section. The HTML report's `measured` chips and the
  provenance value in its header give way to a sentence saying where the counts
  come from, and the capability table's threshold column says in words where
  each threshold comes from.
- **The SPL validator required a bracketed status.** `tests/validate_spl.py`
  reads the status sentence and fails one that does not say whether the search
  has run against a live indexer.

### Changed
- `tests/lint_prose.py` fails on a bracketed provenance or status label in any
  tracked text file, bare or in a code span, including the inflections a writer
  reaches for when the word is banned. `config/classification.yaml` is exempt
  while its SHA-256 matches the one the committed selection manifest records:
  editing its comment would cut the 2026-08-06 run off from the ruleset behind
  it.
- A prose pass over every tracked document against the rules for public text:
  a rhetorical contrast only where a reader really held the rejected view, no
  paragraph that ends by restating itself, no stock words such as "honest",
  "genuinely", "load-bearing" or "deliberately", and a link at the first
  mention of a third-party tool: crt.sh, Tranco, OpenSSL, pySigma and the
  Splunk HTTP Event Collector. `tranco-list.eu` and `openssl-library.org` join
  the prose citation allowlist.
- `ENGINEERING.md` gets a wording pass on stock words and measurement
  vocabulary only. Its rule formulations are shared with the copies in other
  repositories and change with a new edition of the standard. Section 14
  records this repository's departure from section 4.
- `docs/DECISIONS.md` records the decision; `CONTRIBUTING.md`, `CLAUDE.md` and
  the pull request template state the rule; `docs/ARCHITECTURE.md` 1.3,
  `docs/MECHANISMS.md` 2.2, `docs/METHODOLOGY.md` 15.1, `docs/THREAT-MODEL.md`
  2.3, `docs/MVP.md` 1.3 and `docs/SPLUNK.md` 1.1 carry it. `docs/report.md` is
  regenerated.

### Known limits
- The committed selection manifest is the record of the 2026-08-06 run and keeps
  its bias note as written, so the regenerated report still ends that note with
  a sentence the generator no longer writes. The next run replaces it.
- `config/classification.yaml` keeps its one label, for the hash above.
- Earlier changelog entries keep their wording apart from labels and stock
  words, because they record what each release said.
- Whether section 4 of the standard changes for every repository is open, with
  the rest of section 14 (T28).

### Verified
- `make verify`: 419 passed, coverage 82.86%, with zsh 5.9 and bash present, so
  the README's Stage 7 blocks ran in both shells.
- 32 of the 37 new tests fail against 0.16.0. The five that pass are the
  markdown inputs the old lint already refused, labels outside its closed set,
  and the negative control for links, checkboxes and indexing.
- The new lint applied to the 0.16.0 tree finds 166 labels: 128 in markdown, 12
  in detection headers, 14 in the report builder, 6 in code comments and
  configuration, and 6 in tests. On this tree it finds none outside the exempt
  ruleset.

## [0.16.0] - 2026-11-29

The assessment can be exported to Splunk. No aggregate, score or report text
changed.

### Added
- **The assessment reached a SOC only as a markdown file.** The detection pack
  asks its questions in the SOC's Splunk, and the answers this pipeline
  produces never got there. `pqc-splunk` exports the committed aggregates as
  HTTP Event Collector events, one fixed sourcetype per artefact, under the
  contract `ananke-splunk/1` (`docs/SPLUNK.md`). It reads `data/aggregates/`
  and nothing else, passes every event through the structural guard on its own,
  and stops whole on one failure. The handshake record is not exported (T1).
- A review path for a Splunk that belongs to somebody else: `--out` writes the
  exact request body, and `--send-file` guards every line again before sending,
  so an edit made after review is held to the same rule.
- A transport that refuses instead of degrading: verified https, a private CA
  by bundle and no switch that turns verification off, plain http to loopback
  only, no credentials or query string in the URL, redirects refused, response
  body unread, no retry. `--check` reads the health endpoint without the token.
  The token comes from a file readable by its owner only or from the
  environment, is refused rather than trimmed, and is named by its length.
- `detection/splunk/ananke_assessment_dashboard.xml` and two searches over the
  export: five searches dispatched on open, none refreshing, every count of
  vulnerable keys beside its unknown count. `make splunk-export`; `exports/` is
  git-ignored.
- The documents a new network peer requires: `THREAT-MODEL.md` 2.2 with the
  token as an asset, boundary B7 and adversary A9; the peer invariant in
  `ARCHITECTURE.md` 1.2; `MECHANISMS.md` section 14; a `DECISIONS.md` entry for
  aggregates only and no off-switches; Stage 7 in the README; T29. The
  export is the first artefact another system consumes, so the contract-check
  row in section 14 of `ENGINEERING.md` now names the tests that hold it.
- `help.splunk.com` joins the prose citation allowlist, for the HEC and field
  extraction pages `docs/SPLUNK.md` cites.

### Known limits
- Nothing on the Splunk side has been observed: field extraction, the health
  endpoint's answer without a token, the dashboard's rendering, search cost.
  All of it rests on Splunk's documentation until T29.
- On the committed aggregates the export carries two events, the selection and
  the run, because no sector cleared the minimum bucket.

### Verified
- `make verify`: 385 passed, coverage 82.83%, `splunk_export.py` at 90%.
  `tests/test_sprint16.py` holds 60 tests, and fails at collection against
  0.15.8, where the module does not exist.
- The transport tests run a real TLS server on loopback with a CA generated
  per run. Negative controls fail as intended: the same server without the CA
  bundle, a redirect, an edited review file, a refresh attribute on the
  dashboard form.
- The README's Stage 7 blocks run as pasted, in bash 5.2 and zsh 5.9, against
  that server: the health request carries no Authorization header, the posted
  body equals the reviewed file, and the token appears in no output. Five of the
  60 tests need zsh and skip where it is absent. Without `IFS=`, `read` in both
  shells trimmed a pasted token's stray spaces and wrote the trimmed value; the
  blocks use `IFS= read`, and a test pins the refusal.

## [0.15.8] - 2026-11-29

The repository brought to the standard its sibling repositories carry. No
code, aggregate, score or report text changed.

### Fixed
- **The release procedure named a pull request template that was not in the
  tree.** Its `gh pr create --body-file .github/PULL_REQUEST_TEMPLATE.md` read
  a file no commit had added. The template now exists, with the body structure
  the procedure asks for and a self-review checklist whose every line names the
  release that shipped its defect.
- **`ENGINEERING.md` was version 1.0 while a sibling repository carried 1.4**,
  and its own header said section 12 was dated. It is now 1.5: the 1.4 text,
  plus the five rules this repository had added locally, rewritten without
  repository names as 1.2 requires. Section 14 lists where this repository
  departs from the standard: rebase merge, `enforce_admins`, three-segment
  versions, and three gate targets it does not run. Whether to converge is a
  decision, T28.
- **The procedure for branches, pull requests and tags was written nowhere in
  the repository.** `CONTRIBUTING.md` now states it.
- The README's repository map carried three ASCII arrows in comments, which the
  standard's no-ASCII-diagram rule counts; they are words now.

### Added
- `CLAUDE.md`: an AI coding session does not push to `main`, tag or merge, and
  delivers a branch or a patch series with a manifest.
- `.github/dependabot.yml` for action pins only. Python dependencies are left
  out on purpose: `requirements.txt` mirrors `pyproject.toml` by hand, and a bot
  editing one of the two files would create the drift the mirror note warns
  about.
- The README gains the documentation index, security and author sections the
  sibling repositories carry. The CI comment names Rappaport by its codename
  beside the `cve-digest` slug.

### Verified
- `make verify`: 325 passed, coverage 80.94%. `lint-prose` and
  `lint-disclosure` scan the four new and rewritten documents.

## [0.15.7] - 2026-11-29

`make verify` passes on a checkout without `.git`, closing T22. No aggregate,
score or report text changed.

### Fixed
- **The layout check failed on every checkout without `.git`.** It asked `git
  check-ignore` which paths are ignored, and outside a git work tree the answer
  was always no, so the map's `data/raw/`, which git ignores and a clean
  checkout never has, was reported as drift. A release tarball or a Docker
  `COPY` of the tree could not pass the gate it ships with. When git does not
  know the tree, the check now reads `.gitignore` itself: negation, directory
  patterns, anchoring, globs within a component and `**` across them, and the
  rule that a path under an ignored directory stays ignored. Without git and
  without `.gitignore` it still fails closed.

### Verified
- On a copy of the tracked files with no `.git`, `make verify` exits 0 with 322
  passed and 3 skipped, the skips being the tests that need git. Against
  v0.15.6 the same check fails on `data/raw`. A negative control, an undrawn
  module directory in the copy, still fails the check. `make verify` in the
  repository: 325 passed, coverage 80.94%.

## [0.15.6] - 2026-11-29

Certificate fingerprints are caught by value, closing T25. No aggregate, score
or report text changed.

### Security
- **The structural guard caught a fingerprint only under the `sha256` key.**
  The same 64 hex digits under any other key, or inside a free-text string,
  passed (probed 2026-11-15), and a fingerprint resolves to its host through
  the CT logs the data came from. The guard now rejects 64 hex digits and 32
  colon-separated pairs in any value position. Lookarounds keep a SHA-512 from
  matching on a 64-digit window; a git commit or a SHA-1, at 40 digits, passes.
  The selection manifest's ranking-file and ruleset hashes are admitted at their
  exact paths only, so a value under a key that merely ends in `_sha256` fails.
- The prose scan and the HTML report's embedded-data scan report the same
  pattern. No tracked document carries one.

### Verified
- Six cases in `tests/test_sprint15.py` fail against v0.15.5 and pass here; the
  five negative controls pass on both. `make verify`: 312 passed, coverage
  80.94%.

## [0.15.5] - 2026-11-29

One suppression threshold per run, counted on the hosts every label in a bucket
describes. The committed aggregate is re-derived under it and now publishes no
sector (T19).

### Security
- **The threshold counted hosts that no label described.** Aggregation checked
  `hosts_observed`, while every labelled counter in a bucket describes the hosts
  with a parsed certificate. The committed 2026-08-06 education bucket cleared a
  minimum of 5 at 12 hosts observed and published key algorithms, issuers and
  the decision layer for 3. The minimum is now counted on
  `hosts_with_certificate`, in aggregation and in scoring.
- **Three commands took the threshold separately and nothing compared them.**
  `pqc-select`, `pqc-collect` and `pqc-score` each had `--min-bucket` with a
  default of 5, and the field run selected at 5 and aggregated at 1. Selection
  still records the value in its manifest; aggregation and scoring now read it
  there, and a different value on their command line exits 2 unless
  `--min-bucket-override-reason` gives a reason, which the output records and
  the guard scans like any other value. A manifest that exists and cannot be
  read fails closed instead of counting as absent.

### Fixed
- **The scorer suppressed the sector the aggregate published.** From the same
  store, aggregation counted 12 hosts observed against its argument and the
  scorer counted 3 hosts with a certificate against its own default. Both now
  resolve the threshold through one function, from the same store and the same
  manifest.
- **The scorer suppressed a first-party estate smaller than 5.** Aggregation
  relaxed the threshold for an operator's own estate since 0.9.0 and the scorer
  never did, so a two-host engagement got an aggregate and no scores. A store
  of mixed modalities now refuses to be scored as well as aggregated.

### Changed
- `data/aggregates/sectors.json` re-derived from the committed 2026-08-06
  aggregate, not from the raw store: suppression only removes sectors, and the
  decision depends on `hosts_with_certificate`, which the old file carries.
  Education (3 hosts with a certificate) is listed as suppressed; only
  `generated_at` would differ from an aggregation re-run over the same store.
  `docs/report.md` regenerated.
- The disclosure policy in the aggregate and in the scores gains
  `min_bucket_counts`, `threshold_source`, `selection_min_bucket` and
  `override_reason`. The report prints them in one sentence, and says so when no
  sector cleared the minimum instead of drawing an empty table.

### Verified
- Eight behavioural probes of the new rule fail against v0.15.4 and pass here,
  among them the committed aggregate itself, which held a minimum of 1 against
  a manifest at 5. `make verify`: 301 passed, coverage 80.82%.

## [0.15.4] - 2026-11-16

The writing rules a machine can check now run in `make verify`, and the
disclosure scan reads every tracked document instead of a list. No aggregate,
score or report text changed.

### Security
- **The disclosure lint never scanned five tracked documents.** It read
  `docs/*.md` and three root files from a hand-written list, which left out
  `CHANGELOG.md`, `ENGINEERING.md`, `LICENSING.md`, `SECURITY.md` and
  `detection/README.md`. A host identifier committed in any of them would have
  passed CI. The lint now reads the tracked file list; all five pass.
- **Two prose allowlist entries admitted hosts no document used.**
  `raw.githubusercontent.com` and `shields.io` were in `_PROSE_INFRASTRUCTURE`
  from 0.10.0, and `git log -S` finds neither in any document in any commit.
  The second would not have matched a badge anyway, since badges are served
  from `img.shields.io`. Both removed.

### Fixed
- The Makefile's `.PHONY` line lacked `lint`, `lint-spl`, `lint-limitations`
  and `lint-layout`.

### Added
- `tests/lint_prose.py`, in `make verify`. It fails the build on an em-dash in
  any tracked file, or an escape that renders one; on a bracketed label outside
  the closed set, in a code span anywhere or bare in markdown; and on a prose
  allowlist entry no tracked document needs. It and the disclosure lint fail on
  an empty file list instead of passing over nothing.
- The README's Provenance convention states the status markers as a closed set,
  `unknown` included, and a test holds the lint's vocabulary to it.

### Verified
- The seven new cases in `tests/test_sprint15.py` fail against v0.15.3 and pass
  here. `make verify`: 288 passed, coverage 80.15%.

## [0.15.3] - 2026-11-15

Documentation reconciled with the tree, and sources linked for the first time.
The only behaviour change is in the prose scan, which now admits the hosts the
documents cite.

### Fixed
- **Three documents stated the provenance labels differently.** `README.md` and
  `docs/MECHANISMS.md` each said "four labels" and listed a different four; the
  code emits five, `reported` and `assumption` included. All of them, and the
  report legend since 0.15.2, now carry the same five.
- **Both architecture diagrams were stale and drew the scorer wrong.** The
  README diagram was unchanged since 0.6.0, the one in `docs/ARCHITECTURE.md`
  since 0.10.1. Neither drew the cross-check, the key inventory, the HTML
  renderer or the SPL pack, the README's lacked the source seam and modality D
  as well, and both drew `hndl_score.py` reading the sector aggregate. It reads
  the raw store. Both redrawn and parsed with mermaid 11.
- **The README overstated the guard on fingerprints.** It said the structural
  guard rejects certificate fingerprints. It rejects the `sha256` field by name
  and passes the same value under any other key or inside a string (probed,
  T25).
- **`docs/THREAT-MODEL.md` described two holes later releases had closed:** IPv6
  literals, closed in 0.14.0, and the missing control on a reported estate,
  which `pqc-crosscheck` has provided since 0.12.0.
- **`ENGINEERING.md` said ANANKE had no ruff, no mypy and no CI matrix**, all
  added in 0.14.0. `CONTRIBUTING.md` listed four checks in `make verify`.
  `detection/README.md` named `make sigma-check` and `make spl-check`, which do
  not exist; the targets are `lint-sigma` and `lint-spl`.
- **Module paths from before the v0.10.0 namespace move** were still cited in
  `README.md`, `docs/MECHANISMS.md`, `docs/METHODOLOGY.md` and
  `CONTRIBUTING.md`.
- **The README said the 2026-12-31 milestone was "five months out"** and that
  six console scripts are installed. `pyproject.toml` declares nine. The README
  now points at the list instead of counting it.
- **Command blocks in `README.md` and `docs/FIELD-RUN.md` broke in zsh.** An
  inline `#` comment is an argument there, and `<ranking.csv>` is a
  redirection.
- **`docs/METHODOLOGY.md` cited the HAWK attack without a link, as
  unreproduced.** The HAWK team withdrew the scheme from NIST's process on
  2026-07-29, accepting the result. The citation now links the announcement,
  both papers, the forum thread and NIST's round 3 page, and is relabelled.
- **`LICENSING.md` named GitLab as an example of AGPL dual licensing.** GitLab
  is open-core under MIT. The comparison is removed.
- **`docs/MVP.md` contradicted itself on MVP-C**, calling it the furthest from
  ready under a distance estimate saying its blockers had dissolved first.
- **`docs/COMPETITORS.md` quoted figures from a paper whose citation was never
  recorded.** Two searches did not re-locate it, so the figures are withdrawn
  pending the source, and two located measurements are cited instead.
- **`docs/DECISIONS.md` gave one decision no revisit condition**, the rule
  `ENGINEERING.md` section 11 exists to prevent.
- Em-dashes removed from every tracked file: 17 in `README.md`, 8 in
  `docs/MECHANISMS.md` and a pair in this file's 0.7.0 entry, after the one in
  the HTML renderer in 0.15.2. Counted with `grep -o` against v0.15.2.

### Security
- **Citation hosts admitted in the prose scan only.** No document could link a
  source, because the prose scan rejected every hostname. A reviewed set of
  standards bodies and publishers may now appear in committed prose, by exact
  name. The structural guard does not consult the set, and a test pins that
  each entry still fails there.

### Added
- `TODO.md` items T19 to T27 for the gaps found in the field run and in this
  review. Two came from probes: a handshake record committed under
  `data/aggregates/`, which is T1's acceptance test, would fail the disclosure
  lint on its `host` key; and fingerprints are caught by key only (T25).
- `docs/FIELD-RUN.md` section 4: every commit up to v0.15.1 read for committed
  sector data. No emitted bucket held fewer than 5 hosts; which count the
  minimum applies to is open (T19).
- `docs/DECISIONS.md`: the limitations section as the method's scope, citation
  hosts in prose only, and the batch orchestrator, moved from
  `docs/METHODOLOGY.md`.

### Changed
- `docs/MECHANISMS.md` 2.0, reordered to follow the pipeline.
  `docs/METHODOLOGY.md` 15.0, without the sprint ledger, with the rejected
  options moved to `docs/DECISIONS.md` and the defect log completed.
  `docs/THREAT-MODEL.md` 2.1, `docs/ARCHITECTURE.md` 1.1, `docs/MVP.md` 1.1,
  where MVP-A is met with the own-infrastructure claim narrowed.
- The README's "Status" section, a sprint narrative that duplicated this file
  and skipped sprints 10, 11 and 15, is replaced by "Current state".
- `TODO.md`: finished items moved to the done list, statuses brought up to
  date, a second item numbered T11 removed.
- This file: the 0.10.2 entry reflowed so a code span holding an example
  hostname sits on one line. The prose scan's span pattern stops at a line
  break, so the split span left the hostname exposed to it.

### Verified
- Three of the four new cases in `tests/test_sprint15.py` fail against v0.15.2
  and pass here. The fourth pins that admission is by exact name, not suffix,
  and passes on both. `make verify`: 281 passed, coverage 80.15%.

## [0.15.2] - 2026-11-15

The package described itself wrongly in three places a reader meets: the
limitations the generated report prints, the report builder's account of what
it reads, and the version string. No aggregate, score or verdict changed.

### Fixed
- **The generated report still printed the at-rest claim 0.13.0 retracted.**
  `build_report.py` and `html_report.py` each kept a private copy of the
  limitations list, and both still opened with "Cryptography at rest." and
  "HSMs." after the README section was rewritten as four layers and registered
  in `tests/lint_limitations.py`. The lint read the README only, so the copy a
  client receives stayed wrong in 0.13.0 and the seven tagged releases after it.
  Both renderers now print `ananke/reporting/limitations.py`, and
  `make lint-limitations` fails when that list and the README registry
  disagree in either direction.
- **The report builder's docstring denied a read it makes.** It said the module
  had no access to the raw store by construction. Since 0.11.0 the HTML path
  reads `not_before`/`not_after` pairs from the store for the horizon chart,
  which is embedded for first-party estates only, and the HTML header said
  "host-level data was not read by this renderer" when the chart was present.
  Both now state the read. The behaviour is unchanged and was already recorded
  correctly as boundary B6 in `docs/THREAT-MODEL.md`.
- **`ananke.__version__` said 0.10.0 in the twelve tagged releases after
  0.10.0.** It was a literal nobody bumped, and the CI tag check compares the
  tag with `pyproject.toml` only. It is now read from the installed
  distribution, so the version is written in one place.
- The markdown report's provenance legend omitted `reported`, and two of its
  "no data" hints named script paths removed in 0.10.0. They now name
  `pqc-select` and `pqc-capability`.

### Changed
- `docs/report.md` regenerated from the same committed aggregates. Only the
  generator's text differs.

### Verified
- The five new cases in `tests/test_sprint15.py` fail against v0.15.1 and pass
  here. `make verify`: 277 passed, coverage 80.10%.

## [0.15.1] - 2026-08-06

Two corrections to the record, and one defect the first real run exposed in the
gate itself.

### Fixed
- **The layout check's gitignore exemption applied in one direction only.**
  v0.14.3 derived the exemption from `.gitignore` for paths the map draws but
  the tree lacks, and left the opposite direction reading a hand-enumerated
  `SKIP_PARTS`. `runs/`, added in 0.15.0 to hold run logs, is git-ignored,
  was not in that literal set, and broke `make verify` the moment a run
  directory existed on disk. The same rule now reads both ways: if the
  repository ignores a path, the map is not expected to draw it. This is the
  third time an enumerated exemption has failed and the second time the
  derived fix was applied to only half the problem.

### Corrected
- **The 0.15.0 entry said the sector aggregate and the report were not
  committed. They were.** `data/aggregates/sectors.json`,
  `data/aggregates/selection_manifest.json` and the regenerated
  `docs/report.md` landed in `ca7ffad`, one commit before the version bump
  that claimed their absence. The intent stated in 0.15.0 was real and the
  execution did not match it. Nothing was suppressed in that aggregate,
  education clears any threshold under discussion and `lint-disclosure`
  passes, so no disclosure occurred. What was wrong is the record. The tag is
  not moved and the history is not rewritten; the correction lives here,
  which is what a changelog is for.
- The aggregate stays in the tree rather than being removed, because deleting
  it from `HEAD` would leave it in history at `ca7ffad` while making the
  record harder to read, not easier. It carries `min_bucket_size: 1` against a
  manifest that records 5, and that divergence is the first item in sprint 15.

## [0.15.0] - 2026-08-06

The first passive run against a real target set, and a competitive review that
changed what the project may claim about itself. No behaviour changed in this
release; what changed is what is written down.

### Added
- **`docs/FIELD-RUN.md`.** Protocol for running against real infrastructure,
  plus the record of the 2026-08-06 run: 139 domains selected across nine
  sectors, collection complete for one. Three things appeared that no fixture
  predicts: hosts observed without any certificate in CT, a partial collection
  that is indistinguishable from CT silence in the aggregate, and a suppression
  threshold that can differ between the selection and aggregation invocations
  without anything noticing. The crt.sh failure modes were not captured, because
  the run was not put under `tee`. That gap is recorded rather than guessed at,
  and is why the protocol now makes capture mandatory.
- **`docs/COMPETITORS.md`.** A first-pass review of what else exists. The
  collection layer is commodity, the ownership-attestation and scope-guard
  posture has been implemented independently elsewhere, and a CT-derived sector
  posture finding is already published. What the review left standing is the
  detection layer and one unclaimed idea. Recorded because the market-value
  brief asserted uniqueness without ever having looked.
- **`docs/ROTATION-CADENCE.md`.** Issuance cadence as a migration-capability
  proxy, proposed and not implemented. Includes the reason the obvious form of
  it breaks: maximum certificate validity is being cut on a published schedule,
  so a short interval will soon distinguish nothing, and the durable signal is
  dispersion and gaps rather than the interval itself.
- `runs/` added to `.gitignore`. Run logs carry host names.

### Changed
- README repository map extended with the three new documents.

### Not included
- The 2026-08-06 sector aggregate and the report generated from it stay out of
  the commit on purpose. The aggregate records `min_bucket_size: 1` while
  the selection manifest records 5, and nothing reconciles the two invocations.
  Nothing was actually suppressed and the guard passes, so no disclosure
  occurred; the aggregate is withheld because publishing numbers under a
  disclosure policy the project cannot state consistently is the wrong
  precedent to set in the git history. The run is recorded in
  `docs/FIELD-RUN.md`, where the divergence is the finding rather than the
  footnote. The aggregate lands after the threshold is reconciled and the
  collection is complete.

## [0.14.3] - 2026-08-05

`lint-layout` failed in CI a second time, on `data/raw`, and the interesting
part is that the first fix was the wrong kind of fix.

### Fixed
- **The layout check's exemptions are derived, not enumerated.** v0.14.2 excused
  `docs/report.md` by adding it to a literal set; the next clean checkout failed
  on `data/raw`, which is git-ignored and therefore never present. Adding a
  second literal would have worked until the third. The rule now reads: a drawn
  path must exist unless git ignores it, which is the same answer sprint 8 gave
  the hand-maintained disclosure allowlist, and it went unapplied here for two
  releases.
- **Directory patterns need their trailing-slash form.** `data/raw/` matches a
  directory, and once the directory is gone git cannot tell the path was one, so
  querying the bare `data/raw` misses in exactly the situation the check exists
  for. Both forms are now tried.
- A short explicit list survives beside the derived rule, covering generated
  output whose tracking status differs between clones. Two mechanisms, kept
  separate so it stays visible which one is doing the work.
- The regression test built its own repository instead of assuming the
  surrounding checkout has a `.git` directory, since a test that depends on the
  state of its environment is the same class of defect it was written to catch.

## [0.14.2] - 2026-08-05

CI failed on v0.14.1 and was right to. Three defects, one of them in the gate
itself, and the first time continuous integration caught something the local
run had let through - which it could only do because v0.14.0 made it call
`make verify` instead of restating the steps.

### Fixed
- **`make lint` was incapable of failing.** The recipe used
  `command -v ruff && ruff check . || echo SKIP`, and `A && B || C` returns C's
  status, so a real lint error printed "SKIP" and the target exited zero. This
  is absence read as success, in the target written to prevent exactly that, and
  it shipped in the same sprint that added the target. Replaced with
  `if/then/else`, which propagates the exit code; verified by substituting a
  `ruff` that returns 1 and confirming the target now fails.
- **`lint-layout` failed on a clean checkout.** The map draws `docs/report.md`,
  which is generated and therefore absent until something generates it. The
  check called that drift. Generated artefacts are now exempt from the
  drawn-but-absent direction, listed explicitly rather than inferred, and the
  fix was verified by hiding the file and re-running.
- Twenty-four `ruff` findings that were fixed locally but never transferred.

### Changed
- **The manifest is now derived from the tree, not from a hand-picked list.**
  `shasum -c` passed on v0.14.1 while the transfer was still incomplete,
  because a manifest over a chosen set of files verifies that those files
  arrived intact and says nothing about whether the set was sufficient. Thirteen
  files touched by `ruff --fix` were outside it. The control was answering a
  narrower question than the one it appeared to answer, which is its own small
  lesson about verification.

## [0.14.1] - 2026-08-05

### Fixed
- **The repository map in `README.md` had been stale for four sprints.** It
  still drew `collectors/`, `active/`, `scoring/`, `inventory/` and
  `reporting/` as top-level packages after v0.10.0 moved them under `ananke/`,
  and it omitted eight files added since, including `config.py`, `fixture.py`,
  `html_report.py` and six test modules. Found by a reader asking whether it was
  current, which is the same way the stale limitations claim was found in
  v0.13.1 and the same way the CI drift was found in v0.14.0. Three separate
  instances of one class: documentation describing a state the tree left behind.

### Added
- **`make lint-layout`**, in `verify`. Checks the map in both directions: a path
  drawn but absent fails, a path present but undrawn fails. `__init__.py` is
  excluded as structural rather than navigational, and the leaves of
  `detection/`, `config/` and `data/` are represented by their directories,
  which the check knows about explicitly rather than by accident. Verified by
  renaming an entry in the map and confirming both failure directions fire.

This is the third executable check over the repository's description of itself,
after the limitations registry and the CI-calls-the-gate assertion. The pattern
is now the default response to this class rather than a reaction to it.

## [0.14.0] - 2026-08-05

Every defect detected but not yet fixed, closed in one sprint. Two of them were
real holes in the structural guard and one of those was found by a type checker
that had not been running.

### Security
- **T14: IPv6 literals passed both guards.** Neither host pattern matches a
  colon-separated address, so a bare or bracketed literal walked through
  untouched. Closed with candidate nomination plus `ipaddress` validation rather
  than regex alone: an expression loose enough to catch every valid form also
  catches clock times, MAC addresses and C++ scope resolution, while one tight
  enough to avoid them misses compressed forms. Validation is exact by
  construction - `12:34:56` is rejected because it is not an address, not
  because a rule was written about times. `::` and `::1` are exempt, because
  they identify nobody and flagging them would train people to disable the
  guard.
- **Byte-string values bypassed the structural walk.** `assert_no_host_identifiers`
  inspected `str` and recursed into containers, so a `bytes` value was ignored
  entirely. `NameAttribute.value` is `str | bytes` and `cryptography` returns
  bytes for encodings it declines to decode, so a certificate subject encoded
  that way carried host identity into the aggregate. Found by mypy on a return
  type that did not match its declaration, on the first run after the type
  checker was added. Fixed on both sides independently: the parser decodes, and
  the guard treats byte strings as strings, so neither fix depends on the other.

### Added
- `ruff` and `mypy` in the dev dependencies and in `make verify`, converging
  with `cve-digest`. 65 lint findings and 12 type findings resolved; the mypy
  configuration is not strict, because the value here is catching a
  `None` or a `bytes` flowing into a branch that assumes otherwise, which the
  tri-state convention makes the most likely defect shape in this codebase.
- `ENGINEERING.md`: the portable engineering standard distilled from this
  repository and its siblings, with every rule traced to the defect that
  produced it.
- `docs/DECISIONS.md`: rejected options with their reasoning and, for each, the
  condition that should reopen it. A decision without a revisit condition
  becomes a rule nobody remembers the reason for.
- `tests/test_sprint14.py`: 21 cases covering the IPv6 guard in both directions,
  the colon-bearing text that must not be flagged, and a test asserting CI still
  calls the single gate.

### Fixed
- **CI ran weaker than the local gate.** The workflow listed checks
  individually, so `lint-spl` and `lint-limitations` were local-only for a day
  while the Makefile comment claimed "everything CI runs". CI now calls
  `make verify`. The same class as the stale README claim in 0.13.1, in the
  build system rather than the documentation.
- CI gains a Python matrix (3.12 and 3.14, the second being the version
  development actually happens on), an interpreter-free hygiene job rejecting
  tracked patch files and absolute developer paths, and a job asserting a
  pushed tag matches the declared version - which would have caught both of the
  tag-artefact mismatches this project shipped.

## [0.13.1] - 2026-08-05

### Added
- **`make lint-limitations`**, wired into `verify`. Checks the README's "What
  this assessment will not tell you" section against the tree, bidirectionally:
  every bullet must be registered in `tests/lint_limitations.py` with probes,
  and every registry entry must still have its bullet. `must_exist` probes
  assert the code property that makes a claim true is present; `must_not_exist`
  probes assert a denied capability has not appeared. Verified against all three
  drift modes, including the historical one - the at-rest claim that went stale
  when `pqc-keys`-style enumeration existed while the README denied it.
- `CONTRIBUTING.md`: the principle behind the check. A claim the repository
  makes about itself and a reader relies on should be executable, because a
  sentence drifts silently and a test drifts loudly.

### Why this is its own release
The gap it closes was found by a user's question, not by review, and it is the
one class of defect three code reviews structurally could not catch: divergence
between the code and the repository's description of itself. The check now fails
the build on it.

## [0.13.0] - 2026-08-05

Cryptography at rest, and the correction of a claim this repository had been
making about itself.

### Added
- **`pqc-keys` (T17).** Summarises an operator-supplied key management export
  (Azure Resource Graph, `aws kms describe-key`, GCP KMS list) into sector
  counts. The engagement needs no credentials into the client's key
  management: they produce the export, so provenance is `reported` for the
  same reason the offline certificate estate is.

  Two design points carry it. **Signing and wrapping keys are counted
  separately**, because a wrapping key carries harvest-now-decrypt-later
  exposure while a signing key carries forgery-after-Q-day exposure on a longer
  and differently regulated horizon, and a combined figure means nothing for
  either. **Symmetric keys are counted and excluded from migration scope**
  rather than omitted, so the report can say the AES layer is fine instead of
  leaving a client to assume the worst.

  The strongest at-rest finding available needs no new observation and is
  surfaced as its own counter: a key with no expiry is a key nobody planned to
  rotate, which makes it a key nobody planned to migrate. That is a statement
  about crypto-agility rather than cryptography, which is the thesis of the
  project.
- `tests/test_sprint13.py`: 35 cases, including tri-state classification on a
  third input path, the purpose split, epoch and ISO expiry, absent versus
  unknown rotation policy, and that no key identifier or vault name reaches the
  written output.

### Changed
- **`README.md` corrected.** The flat claim that the assessment "does not see
  cryptography at rest" was false against the repository's own contents
  (`detection/kql/arg_keyvault_key_inventory.kql` has enumerated stored
  asymmetric keys since sprint 4) and unhelpful to a reader, because at rest is
  four layers and only two are post-quantum problems. Now stated as four:
  bulk AES is out of migration scope entirely and needs no budget; the
  asymmetric wrapping layer is the real exposure and is countable; signing keys
  run on a different clock; application-layer cryptography is invisible and the
  project does not pretend otherwise. Keys held outside any managed service are
  named as the category no modality here can reach, and usually the worst part
  of an estate.

## [0.12.0] - 2026-08-05

The control on the client who supplies a convenient dump, and a second
detection target.

### Added
- **`pqc-crosscheck` (T12).** Compares an operator-supplied estate against the
  same operator's public Certificate Transparency footprint. This is the only
  available control on adversary A3: nothing inside a directory of certificates
  can show the directory is the estate, but the operator can be looked for in a
  record they do not curate.

  The asymmetry is the design. Publicly logged and absent from the dump is a
  finding. Declared and not publicly logged is *not*: internal PKI never
  reaches a public log, and counting it as a discrepancy would produce noise in
  proportion to how well the internal CA is run. The blind spot - a host both
  internally issued and omitted - is stated in the output rather than implied.

  Output is counts. Host names are compared in memory and never written: the
  result is "two publicly logged certificates were not in the supplied set",
  never which two. The operator reproduces the list locally; a report that
  travels does not carry it. Written through the guard anyway.
- **SPL detection pack** (`detection/spl/`), four searches alongside the KQL
  set: key-exchange inventory with numerator and denominator from one filter,
  certificates with no renewal scheduled before the milestone, crypto-library
  capability, and a burndown trend using `tstats` where a data model exists.
  Version comparison uses a zero-padded numeric key rather than string
  comparison, because `"3.5"` sorts below `"3.10"` and that exact defect
  shipped once in the pipeline (F2, sprint 6).
- **`make spl-check`**, wired into `verify`. It parses nothing: there is no
  offline SPL parser worth trusting, and half of one would pass broken
  searches while implying they were checked. It verifies discipline instead -
  every search declares its question, source assumption and validation status,
  the milestone is a macro rather than a retyped date, and no search filters on
  `="true"` in a way that drops the `unknown` state.
- `tests/test_sprint12.py`: 16 cases, pinning the asymmetry from both
  directions, normalisation against false discrepancies (a CT wildcard against
  the declared apex), count-only output, and the lint's own rules.

### Changed
- **T4 is no longer blocked.** Dev instances of both Splunk and Azure Sentinel
  are obtainable through existing vendor relationships (T15), which removes the
  access problem that made MVP-C inexpressible in sprints. `docs/MVP.md` revised
  accordingly: the path that looked furthest from ready is the one whose
  blockers dissolved first.
- T16 recorded: Sigma rules parse but no backend compilation output is
  committed. Gating for the content-pack path.

### Fixed
- The SPL lint flagged this repository's own comment warning against the
  dropped-`unknown` anti-pattern, because content checks ran over the whole
  file. Scoped to the search body, which is how a linter avoids teaching people
  to stop documenting what it checks for.

## [0.11.1] - 2026-08-05

Threat-model review (v2.0) and the one code fix it produced.

### Security
- **A7, re-identification through quasi-identifiers.** The HTML horizon chart
  embedded per-certificate validity date pairs on the assumption that dates
  carry no identity. On the reference estate every `(not_before,
  not_after)` pair is unique, and Certificate Transparency is searchable by
  those fields, so the "anonymous" segments were a de-anonymisation oracle for
  any host in CT. The chart now renders for first-party estates only, where the
  hosts belong to the commissioner; a third-party report gets counts and bands,
  never per-certificate segments. Pinned by a test.

### Documentation
- `docs/THREAT-MODEL.md` to version 2.0: every documented residual risk
  re-probed against the code. Two corrected in the project's favour (punycode
  IDNs, URLs-with-credentials, e-mail local parts and uppercase hosts are all
  caught, not open as previously stated); the boundary map gains B5 (command
  line) and B6 (the chart's raw-store read); A7 added; A8 records that the patch
  delivery chain itself failed twice this week and gets a `MANIFEST.sha256`
  control from sprint 12.

### Known issues
- T14: IPv6 literals bypass the structural guard. Found in this review, tracked
  with an acceptance test, low exposure today.

## [0.11.0] - 2026-08-05

The report becomes a decision document. Sprint 11 in three moves: the
milestone becomes configuration, the aggregate grows the split a plan is built
from, and the report renders to HTML through the same disclosure gate as
markdown.

### Added
- **Configurable milestone.** `ananke/config.py` reads `milestone.date` from
  `weights.yaml` (default 2030-12-31, the EU coordinated roadmap date, kept
  with its provenance). `--milestone` on `pqc-collect`; sources stamp each
  record with the milestone it was parsed under.
- **Decision layer in the aggregate**, per sector, counts only:
  `self_resolving_via_rotation` vs `intervention_required` (recomputed from
  `not_after` against the aggregation-time milestone, never read from the
  stored boolean, so one store reclassifies under any milestone without
  recollecting), expiry-year distribution of the intervention class, rotation
  bands, `rotation_stats` (median/min/max validity and rotations-before-
  milestone), and issuer distribution.
- **`pqc-report --format html`.** One file, no network requests, designed dark
  palette via `prefers-color-scheme`, print forces light. Interactive validity
  horizon: every certificate as a date segment against a movable milestone
  rule. Every interpolated value is escaped at the point of use; the chart
  payload embeds date pairs only and the renderer drops any other field.
- `tests/test_sprint11.py`: 13 cases covering the milestone swing, counter
  emission, the issuer near-miss, escaping, and the embedded-data scan.

### Changed
- `valid_beyond_2030_milestone` renamed to `valid_beyond_milestone`, with the
  old key still read everywhere (stores and scoring subjects from earlier
  versions keep working). Records now carry `milestone_date`.
- The report guard understands HTML: `<script>`/`<style>` bodies are stripped
  before the prose scan - JavaScript is full of host-shaped tokens
  (`ms.value`, `Date.UTC`) that are code, not content - and every string
  literal inside script blocks is then walked separately, so a host
  identifier smuggled into embedded data still fails while the code around it
  does not. Code is repository-reviewed; data changes per engagement, which
  is why data gets the stricter path.

### Security
- **Issuer distribution near-miss, caught during development.** On a
  self-signed certificate the issuer IS the subject, so counting issuer CNs
  would have walked host identity straight into committed aggregates - the
  guard's A1 class, introduced and stopped inside one sprint by the sprint 2
  suppression test. Shipped version counts `issuer_o` only, drops any
  host-shaped value, and buckets the rest as self-signed. Pinned by two
  regression tests.

## [0.10.2] - 2026-08-05

*Released as part of v0.11.0: the fixes below were cut on the same day and the
patch was folded into the minor release rather than tagged separately.*

Security review of the sprint 9-10 surface, done by probing rather than
reading. Three findings, all fixed, all pinned with regression tests. The
threat model gains an adversary class (A6) and records what was probed and
held: path traversal through a subject CN cannot escape the store, and a 50 MB
junk file parses in milliseconds with an error recorded.

### Security
- **S1: the sector label could publish an organisation name.** The label given
  with `--sector` becomes a dictionary key in the committed aggregate, and the
  disclosure guard walks values, never keys, so
  `--sector "acme-bank.pl production"` shipped a name into the one artefact
  that promises to contain none. Labels are now shape-validated at the source: a plain categorical
  token, lowercase, no dots - the dot being exactly what makes a string
  host-shaped. Aggregation re-checks every key independently, so a future
  source that forgets the first check fails at the second.
- **S2: the same channel carried markup.** A label containing `<script>` or
  markdown table syntax was stored verbatim: cross-site scripting waiting for
  the HTML renderer, table injection already reachable in the markdown one.
  Refused by the same shape validation.
- **S3: one crafted certificate stopped the whole run.** A subject CN is capped
  at 64 bytes by X.509, but a SAN dNSName is not, and host identity falls back
  to SAN, so a 250-character SAN crashed the store write with `OSError: File
  name too long`. Store keys are now capped at 120 characters with a SHA-256
  suffix that preserves uniqueness; a hostile estate cannot stop an assessment
  with one long name.

### Added
- `docs/THREAT-MODEL.md` A6: a hostile estate that attacks the run itself,
  with the empirical results of the probes that held and the residual risk
  (volume exhaustion) that is accepted and why.
- Six regression tests covering all three findings, including the
  defense-in-depth path where a record bypasses source validation.

## [0.10.1] - 2026-08-05

### Fixed
- Two mermaid diagrams failed to parse on GitHub. `;` separates statements in
  mermaid, so one inside a sequence note and one inside a flowchart label
  truncated the statement and the whole block rendered as an error box. Both
  introduced in v0.10.0.
- `tests/test_sprint10.py` now fails the build on a semicolon inside a mermaid
  statement. This class of defect is invisible to `make verify`: the markdown is
  valid, the disclosure lint passes, and the breakage appears only when the
  forge renders the page. `classDef` and `class` lines are the exception, since
  they end in `;` legitimately.

## [0.10.0] - 2026-08-05

Consistency pass against the sibling repositories in the same portfolio, plus
the packaging defect that review turned up.

### Changed
- **One package instead of five.** `collectors`, `active`, `scoring`,
  `inventory` and `reporting` were top-level packages, so installing this wheel
  planted five collision candidates in site-packages under names generic enough
  that a collision was a matter of time. They now live under `ananke`. The
  distribution is still `pqc-crypto-agility-assessment` and the console scripts
  are still `pqc-*`: a slug is a search term and a command is typed by hand,
  while an import path is a namespace and needs to be unique rather than
  descriptive. **Breaking for anyone importing the modules directly.**
- The refactor exposed two latent couplings, both fixed: `weights.yaml` was
  addressed through the repository root, which an installed wheel does not have,
  and the disclosure guard's repository sentinel tested for a directory that no
  longer exists.
- Documentation filenames are uppercase, matching `phantomatics`:
  `MECHANISMS.md`, `METHODOLOGY.md`, `MVP.md`. Generated output stays lowercase
  (`report.md`), so the case now distinguishes a design document from an
  artefact.
- The naming convention in `README.md` was wrong and is rewritten. It claimed
  codenames stay out of package names, which `phantomatics` does not do and
  this release no longer does either.
- `README.md` declared three provenance labels. `reported` shipped in v0.9.0 and
  the list was never updated.
- `requirements.txt` states that `pyproject.toml` is the source of truth rather
  than silently competing with it.

### Added
- `SECURITY.md`: how to report a defect in the guard privately, what counts as
  a vulnerability here, and why silent metric distortion is treated as one.
- `docs/THREAT-MODEL.md`: five adversaries against the two promises this project
  is published on, including the client who supplies a convenient inventory, and
  what the residual risk is in each case.
- `docs/ARCHITECTURE.md`: component view with a block-to-documentation index,
  maintained as a table so a rename cannot go stale unnoticed. Needed since the
  pipeline stopped being a line in v0.9.0.
- `pqc-fixture`: three synthetic estates. `clean` is a plausible estate,
  `partial` is the paying adversary who omits what would fail, `hostile` has
  filenames contradicting subjects, underscore-glued identity, an empty subject
  and a file that is not a certificate. Borrowed from `phantomatics`, where the
  adversarial world is what validated the design and the clean world only ever
  confirmed the obvious.
- `tests/test_sprint10.py`: twelve cases running the offline path against those
  estates. The ones that matter most are that the hostile world neither crashes
  nor puts a host identifier into the aggregate, and that the partial world is
  indistinguishable from a complete one on the data alone.
- Prose-only allowlist for the repository's own publishing infrastructure. A
  CI badge is a URL to the forge; `github.com` in a collected record is still a
  host identifier and still fails the structural guard.
- CI badge, `NOTICE`.

## [0.9.0] - 2026-08-05

The collector stops being welded to Certificate Transparency. An operator can
now hand over a directory of their own certificates and get the same analysis,
offline, with no network peer at all.

### Added
- `collectors/sources.py`: a source seam. A source declares not only where
  bytes come from but the regime that follows from it - `provenance`,
  `modality`, and whether the estate is first party.
- `LocalPemSource`: reads PEM and DER from a directory. Host identity is taken
  from the certificate subject, falling back to SAN, never from the filename: a
  filename is a label someone typed, the subject is part of the signed object.
  A certificate with neither is keyed `unidentified-<stem>` rather than given an
  invented host.
- `CrtShSource`: the previous behaviour, unchanged, behind the same interface.
- `--source {crtsh,local-pem}`, `--pem-dir`, `--sector` on `pqc-collect`.
- `tests/test_sprint9.py`: 14 cases covering host derivation, per-host grouping,
  the first-party regime, store compatibility, and the suppression invariant.

### Changed
- **The aggregate reports the regime it was produced under** instead of the
  constants `measured` and `A_passive_public_ct`. A CT sample and an operator's
  declared estate are different epistemic objects and the output now says which
  one it is.
- **New provenance value: `reported`.** Certificates in an operator's dump are
  parsed by us, so their fields stay `measured`; the *completeness* of the set
  is the client's claim and nothing observed. The label sits at the set level,
  not the field level.
- Minimum bucket size is relaxed only for a first-party estate, and only
  because a source asserted it. Suppression protects a third party from being
  identified through a sector of one; a paying operator has nobody to be
  protected from, and suppression there would delete the deliverable. No
  argument disables suppression for CT data, and a test fails the build if one
  appears.
- Aggregation refuses a raw store holding more than one modality
  (`MixedModalityError`) rather than summing them into a number with no
  referent. An unrecognised modality tag resolves to the conservative row, and
  a store written before this release still aggregates as passive CT.

### Note
This closes the gap between the repository and an external commitment: the
offline first-party path was described before it existed.

## [0.8.1] - 2026-08-04

Documentation-only patch. No code changes; `collectors/`, `scoring/`,
`inventory/`, `active/` and `reporting/` are byte-identical to 0.8.0.

The 0.8.0 tag was cut before the codename and release criteria landed, so the
published sdist and wheel carried a `README.md` without either. Rather than move
a published tag, this releases the documentation state as a patch.

### Added
- Project codename **ANANKE** recorded in `README.md` (*On the name*, plus the
  naming convention that keeps codenames out of the slug, package name and
  console scripts), and in the headers of `METHODOLOGY.md`, `MECHANISMS.md` and
  `MVP.md`.
- `docs/MVP.md`: release criteria for the three candidate audiences.
- `CONTRIBUTING.md`: new documentation must be staged before `make verify`,
  since the derived filename allowlist reads `git ls-files` and does not know an
  untracked file yet.

### Verified
- The derived allowlist resolves through `git ls-files` under GitHub Actions,
  not only through the filesystem fallback used in local containers. Previously
  an inference; now observed on a green run against the 0.8.0 tree.

## [0.8.0] - 2026-08-04

Correctness sprint against the disclosure guard, the module that enforces the
scope statement. One defect class, one self-inflicted regression, and the end
of the hand-maintained filename allowlist that produced both.

### Fixed
- **Host identity adjacent to an underscore passed both guards.** `HOSTNAME_RE`
  and `IPV4_RE` were anchored on `\b`. Underscore is a word character, so no
  boundary exists between `_` and a letter and no match could begin there:
  `acme_bank.pl`, `cn=corp_bank.pl` and `host_10.0.0.1` produced no regex match
  at all and were written out silently. Boundaries are now explicit, treating
  `_` as a delimiter and catching a host glued to a trailing suffix
  (`bank.pl_backup`) as well. Present since the guard shipped in sprint 2.
- **The strict guard had acquired filename exemptions it was documented never
  to have.** The sprint 7 CI fix added repository document names to
  `ALLOWED_TOKENS` so the prose lint would stop failing on `LICENSING.md`; that
  set is shared with `assert_no_host_identifiers`, so `{"source":
  "mechanisms.md"}` became publishable structured output. The two allowlists
  are now separated by intent.
- **Eight of twenty-four `ALLOWED_TOKENS` entries were unreachable.** Every one
  contained an underscore, which the regex could never yield as a whole token
  (`hndl_score.py` tokenises as `score.py`). Removed.

### Changed
- **Repository filenames are derived, not listed.** `_repo_file_tokens()` reads
  the tracked file list via `git ls-files`, falling back to a scoped filesystem
  walk for a source tarball with no `.git`, and fails closed to an empty set.
  Names under `data/` are never eligible, since a filename there can be
  host-derived. Admitted in `scan_text` only, behind an explicit
  `repo_files=True` argument that the structural guard never passes.
- `ALLOWED_TOKENS` reduced to the five tokens that are not filenames or are
  emitted by the writers.

### Added
- `tests/test_sprint8.py`: nine cases failing against 0.7.0, covering both
  boundary defects in both patterns, the strict/prose split, the git and
  fallback derivation paths, exclusion of the raw store, fail-closed behaviour,
  and a build-breaking check that no `ALLOWED_TOKENS` entry is unreachable.
- Version-string cases (`3.5.0.2024`, `1.1.1w`) pinning the looser boundary
  against false positives in the other direction.
- **Project codename: ANANKE**, after Stanislaw Lem's story of that name. The
  repository slug, package name and console scripts are unchanged and stay
  descriptive: the naming convention keeps codenames in documentation and out of
  anything CI, PyPI or an import path resolves. Rationale in `README.md` under
  *On the name*.
- `docs/MVP.md`: release criteria for the three candidate audiences, each with a
  definition of done, a distance estimate and its blockers. `TODO.md` records
  what is not done; this records what finished means, which was unstated for
  eight sprints.

## [0.7.0] - 2026-08-03

Capability sprint. Closes the last two `null` entries in the capability
configuration with primary-sourced values, and adds a resolver mechanism to
express a *sourced negative*, a confirmed absence, as distinct from unknown.

### Added
- **NSS capability threshold: 3.118** (`measured`). The standardised ML-KEM TLS
  groups landed in NSS 3.118 (`mlkem768x25519` made default, `secp256r1mlkem768`
  and `secp384r1mlkem1024` added). The pre-standard Kyber draft was disabled in
  3.116 and 3.117 added no TLS ML-KEM, so 3.118 is a clean cutover, not a
  default-flip over an earlier non-default window. Primary sources in the config.
- **LibreSSL as a sourced negative.** A 2025 survey found no PQC in any released
  LibreSSL version through 3.9. New config field `pqc_absent_through` records the
  verified ceiling: a version at or below it resolves to `not_capable` from the
  source; a newer release resolves `unknown` rather than being assumed
  incapable on a version the source never examined.
- `tests/test_sprint7.py`: NSS threshold cases, LibreSSL sourced-negative in both
  directions, and resolver precedence (a positive threshold wins over
  `pqc_absent_through`).

### Changed
- `resolve()` gains the `pqc_absent_through` branch. A positive
  `pqc_hybrid_kex_from` still takes precedence; the negative path is consulted
  only when no positive cutover exists.
- Capability config bumped to 1.1 (2026-08-03).
- Docs realigned: methodology, mechanisms, README, TODO no longer describe NSS
  and LibreSSL as `null -> unknown`.

## [0.6.0] - 2026-08-02

Correctness sprint. Three defects found by review of the 0.5.0 tree, each of
which produced a plausible wrong number and no crash, the failure mode that
matters most for a tool whose product is a count. All three now have regression
tests that fail against the 0.5.0 code.

### Fixed
- **Unidentified algorithms no longer report as post-quantum.** `certparse`
  returned `quantum_vulnerable=False` for any key or signature OID it could not
  identify, which downstream cannot be told apart from a PQC algorithm read from
  the certificate: the aggregator counted it as a PQC indicator and the
  vulnerable-key count shrank. The flags are now tri-state
  (`True` / `False` / `None`), so unknown stays unknown, prices as 0.5 in
  scoring with provenance `unknown`, and appears as its own bucket in the
  aggregate. Silent inflation of PQC adoption in the direction that flatters
  the estate.
- **Truncated version strings resolve correctly.** `compare_versions("3.5",
  "3.5.0")` returned -1, so an inventory export that truncates a trailing zero
  resolved an upgraded host as `not_capable`. Trailing numeric zeros are now
  insignificant; a non-zero tail still decides. The pre-release ordering
  limitation is documented in the function rather than half-fixed.
- **The disclosure guard now sees IPv4 literals.** `HOSTNAME_RE` requires an
  alphabetic final label, so a dotted quad passed through the structural guard
  and could reach a committed aggregate. IPv4 detection added to both the
  structural guard and the prose scan, with octet range-checking so version
  strings are not false-positived.

### Added
- `docs/MECHANISMS.md`: how each mechanism works, for readers who want the
  implementation rather than the thesis or the epistemics.
- `tests/test_sprint6.py`: regression guards for the three fixes, plus coverage
  of report rendering and store-level scoring.

### Changed
- Coverage floor raised 65 -> 70 (73.85% with 108 tests at the time). The floor
  is a ratchet; the remaining margin is headroom against refactors, not slack.
- Removed the unused `CLASSICAL_VULNERABLE` constant from `certparse`.

## [0.5.0] - 2026-07-30

First tagged release. Repeatable PQC crypto-agility assessment: passive
discovery, HNDL scoring, detection content, reporting, with coverage and
disclosure gates enforced in CI.

### Added
- Passive certificate collection over public Certificate Transparency
  (collectors/crtsh.py, passive_cert.py, certparse.py), local raw store
  (collectors/store.py), public-ranking target selection (collectors/select_targets.py).
- Sector-level HNDL exposure scoring with a configurable weights/horizon model
  and a config validator (scoring/hndl_score.py, `pqc-score --validate-config`).
- PQC capability resolution from a software inventory export
  (inventory/pqc_capability.py).
- Detection pack: Sigma (Schannel TLS negotiation, Zeek TLS classical-only,
  Zeek TLS PQC-hybrid, Zeek x509 vulnerable-key-beyond-2030) and KQL/Sentinel
  (Key Vault key inventory, MDE certificate inventory beyond 2030, MDE crypto
  library capability, App Gateway TLS migration burndown).
- Active PQC-hybrid handshake probe, allowlisted hosts only, OpenSSL >= 3.5
  (active/handshake_demo.py).
- Report rendering from committed aggregates (reporting/build_report.py).
- Disclosure lint scanning committed artefacts for host identifiers
  (collectors/disclosure.py, tests/lint_disclosure.py).
- Provenance values (`measured`, `inference`, `assumption`, `speculation`)
  across outputs and docs.
- Packaging (pyproject.toml), Make targets, and a `make verify` gate:
  coverage floor, Sigma validation, scoring-config validation, disclosure lint.

### Notes
- Sector aggregation only; no entity is named alongside a vulnerability label.
- Third-party estate read from public data only; active probing limited to own
  and reference infrastructure.

[0.5.0]: https://github.com/jerzy99jerzy/pqc-crypto-agility-assessment/releases/tag/v0.5.0

[0.6.0]: https://github.com/jerzy99jerzy/pqc-crypto-agility-assessment/releases/tag/v0.6.0

[0.7.0]: https://github.com/jerzy99jerzy/pqc-crypto-agility-assessment/releases/tag/v0.7.0
