# Splunk export

Project codename: ANANKE.

Version 1.1, 2026-12-20: what rests on Splunk's documentation is said in the
sentence, and the provenance column shows field values. Version 1.0
(2026-11-29): `pqc-splunk`, implemented in `ananke/reporting/splunk_export.py`.

`pqc-splunk` puts the assessment itself into Splunk, beside the telemetry the
SPL pack in `detection/spl/` searches. It reads `data/aggregates/` and nothing
else, so what reaches an index is what this repository is allowed to commit:
sector counts, scores, key and capability counts, and the selection manifest.
Every event passes the structural disclosure guard on its own before anything
is written or sent, and one failing event stops the export whole.

Everything below about Splunk's side comes from Splunk's documentation. None of
it has been observed on a live indexer yet (T29).

## What is exported

The last column is the value of the `provenance` field the events carry, with
the values of the narrower provenance fields where an artefact has them.

| Artefact | Written by | Sourcetype | Events | `provenance` |
| --- | --- | --- | --- | --- |
| `selection_manifest.json` | `pqc-select` | `ananke:selection` | 1 | `measured`; `bias_provenance` is `inference` |
| `sectors.json` | `pqc-collect` | `ananke:sector` | 1 per sector | `measured`, or `reported` for a first-party estate |
| `hndl_sector_scores.json` | `pqc-score` | `ananke:score` | 1 per sector | `inference`; `horizon_provenance` is `assumption` |
| `key_inventory.json` | `pqc-keys` | `ananke:keys` | 1 per sector | `reported` |
| `estate_completeness.json` | `pqc-crosscheck` | `ananke:crosscheck` | 1 | `measured` |
| `pqc_capability.json` | `pqc-capability` | `ananke:capability` | 1 per library and version | `measured`; `interpretation_provenance` is `inference` |
| every export | `pqc-splunk` | `ananke:run` | 1 | `measured` |

Not exported, and named in the run event's `skipped` list:

- `handshake_demo.json`, because it names the allowlisted hosts it probed and
  the structural guard does not admit it (T1).
- Any other file in the directory. An artefact is exported only after somebody
  has written the mapping for it.

The raw store and the target list are never opened.

## Commands

```bash
pqc-splunk --dry-run
pqc-splunk --out exports/assessment.json
pqc-splunk --send-file exports/assessment.json
pqc-splunk --send
pqc-splunk --check
```

- `--dry-run` prints every event and writes and sends nothing.
- `--out` writes the batch to a file, exactly the body an HTTP Event Collector
  request would carry: one JSON object per line. Without a path it writes
  `exports/splunk-hec-<UTC time>.json`, which is what `make splunk-export`
  does. `exports/` is git-ignored.
- `--send-file` sends a file written by `--out`, after reading every line back
  and running the guard on it again. A line that is not an `ananke-splunk/1`
  envelope, or that fails the guard, refuses the whole file. The index is fixed
  when the file is written: `--index` is refused here, and `ANANKE_HEC_INDEX`
  is not read.
- `--send` builds the events and sends them in one step.
- `--check` asks the collector's health endpoint whether the path works,
  without the token and without data.

Exit codes: 0 done, 2 configuration or input error, 3 refused by the disclosure
guard with nothing written or sent, 4 delivery failed.

The review path, `--out` then `--send-file`, exists for an engagement where the
Splunk belongs to somebody else: its owner reads, line by line, what will
enter their index before it does.

## Configuration

| Variable | Meaning |
| --- | --- |
| `ANANKE_HEC_URL` | the collector, `https://` with the port, and either no path or an event endpoint: `/services/collector`, `/services/collector/event` or `/services/collector/event/1.0` |
| `ANANKE_HEC_TOKEN_FILE` | a file holding the token, readable by its owner only (0600 or stricter), at most one trailing newline |
| `ANANKE_HEC_TOKEN` | the token itself, when a file is not practical; set one of the two, never both |
| `ANANKE_HEC_CA_BUNDLE` | a PEM file with the CA that issued the collector's certificate, for a private CA |
| `ANANKE_HEC_INDEX` | the index every event names; `--index` overrides it; without either the token's default index applies |
| `ANANKE_HEC_ALLOW_HTTP_LOOPBACK` | `1` allows plain http to a loopback address only, for a development collector |

The token is never a command-line argument, where the process list would show
it. A token that carries whitespace is refused, not trimmed, and the error
gives its length and nothing else. A token file that grants group or others
any access is refused.

## The receiving side

- **One token for this sender, limited to one index.** The token's stanza
  names the index in both `index` and `indexes`, so the collector refuses a
  mistyped `--index` instead of filing the events somewhere else.
- **Sourcetype comes from the event.** Each envelope names its sourcetype, so
  the token's default sourcetype does not apply to these events.
- **Fields are JSON.** Each event is a JSON object, and Splunk extracts JSON
  fields at search time for a sourcetype left at the default `KV_MODE = auto`,
  because `AUTO_KV_JSON` defaults to true
  ([automatic key-value extraction](https://help.splunk.com/en/splunk-enterprise/manage-knowledge-objects/knowledge-management-manual/10.4/use-the-configuration-files-to-configure-field-extractions/configure-automatic-key-value-field-extraction)).
  A `props.conf` stanza with `KV_MODE = json` for each `ananke:*` sourcetype
  says it explicitly. Setting `INDEXED_EXTRACTIONS = JSON` as well, for the same
  sourcetype, extracts every field twice.
- **Time is the artefact's.** Each event's `time` is the `generated_at` of the
  artefact it came from, so `_time` says when the assessment data was produced.
  The run event's time is the export.
- **No `host` field is set.** The collector assigns one. A value set here would
  be a hostname inside a payload, which the guard refuses.
- **Re-exporting is safe to de-duplicate.** The same aggregate exported twice
  arrives twice with two `export_id` values and the same `artifact` and
  `artifact_generated_at`. The shipped searches keep the latest event per
  sector and modality, per week in the trend; a search that counts across
  exports de-duplicates on `artifact`, `artifact_generated_at` and `sector`, or
  `library` and `version`.

## The contract, `ananke-splunk/1`

Every event carries six fields: `schema`, `export_id`, `ananke_version`,
`artifact`, `artifact_generated_at` and `provenance`. The run event carries
four of them, all but the two artefact fields, because it describes the
export as a whole. The rest by sourcetype:

| Sourcetype | Fields |
| --- | --- |
| `ananke:sector` | `sector`, `modality`, `milestone`, `hosts_observed`, `hosts_with_certificate`, `key_vulnerable_true`, `key_vulnerable_false`, `key_vulnerable_unknown`, `beyond_milestone_true`, `beyond_milestone_false`, `beyond_milestone_unknown`, `self_resolving_via_rotation`, `intervention_required`, `pqc_indicators_observed`, `key_algorithms`, `signature_algorithms`, `validity_days_buckets`, `rotation_bands`, `intervention_expiry_years`, `issuers`, `rotation_stats`, `min_bucket_size`, `threshold_source` |
| `ananke:score` | `sector`, `model_version`, `n`, `score_mean`, `score_min`, `score_max`, `band_distribution`, `confidentiality_horizon_years`, `horizon_provenance`, `exposure_years_beyond_milestone`, `min_bucket_size`, `threshold_source` |
| `ananke:keys` | `sector`, `modality`, `milestone`, `keys_observed`, `quantum_vulnerable_true`, `quantum_vulnerable_false`, `quantum_vulnerable_unknown`, `no_expiry_set`, `outlives_milestone`, `expires_before_milestone`, `rotation_policy_present`, `rotation_policy_absent`, `rotation_policy_unknown`, `hsm_backed`, `vulnerable_by_purpose`, `key_families`, `purposes` |
| `ananke:crosscheck` | `check`, `reported_hosts`, `publicly_logged_hosts`, `in_both`, `publicly_logged_not_in_reported_set`, `reported_not_publicly_logged`, `public_coverage_of_reported_set` |
| `ananke:capability` | `library`, `version`, `verdict`, `reason`, `threshold`, `threshold_provenance`, `rows`, `devices`, `interpretation_provenance`, `inventory_file`, `rows_in_export`, `distinct_devices_in_export` |
| `ananke:selection` | `ranking_file`, `ranking_sha256_prefix`, `rules_file`, `rules_sha256_prefix`, `rows_in_scope`, `filters`, `sector_counts`, `undersized_sectors`, `min_bucket_size`, `unclassified`, `ambiguous_domains`, `rule_collisions`, `known_bias`, `bias_provenance` |
| `ananke:run` | `exported_at`, `artifacts`, `skipped`, `event_count`, `milestone`, `modality`, `disclosure` |

The tri-states are emitted whole, zero included: a search never needs a "field
absent" case, and a missing unknown count cannot be read as zero. Every key in
an aggregate counter other than `True` and `False` is counted as unknown, so a
state added later lands in the unknown bucket rather than disappearing.

The selection event carries the first 16 hexadecimal digits of the ranking and
ruleset hashes, as the report prints them. The full values stay in the committed
manifest, the one place the guard admits them.

`tests/test_sprint16.py` holds the events to the contract and this table to
the events, so the code and the document cannot drift apart unnoticed. A new
field keeps the identifier and is added to the table; a renamed or removed
field, or one whose meaning changes, moves the contract to `ananke-splunk/2`.
The identifier has no dot because the guard reads a dotted name as a hostname.

## Transport

Each rule is a refusal, with no weaker mode to fall back to.

- https only. Plain http is accepted to a loopback address alone, with
  `ANANKE_HEC_ALLOW_HTTP_LOOPBACK=1`.
- Certificate verification is always on, hostname included. A private CA is
  trusted through `ANANKE_HEC_CA_BUNDLE`, and the bundle then replaces the
  system trust store for the run instead of adding to it, which also shuts out
  an interception CA the system store may hold (`THREAT-MODEL.md`, A9). Python's
  `ssl` module reads OpenSSL's trust files and not the macOS Keychain, so by our
  reading a CA trusted in Keychain Access still needs the bundle; nobody has
  tried it on a Mac yet. Nothing turns verification off.
- The token travels in an `Authorization: Splunk` header. A URL with a query
  string, a fragment or credentials is refused, which refuses the collector's
  query-string authorisation as well.
- Redirects are refused, not followed. A redirect would re-send the body and
  the header to wherever the receiver points.
- The response body is not read. The status code decides, and nothing the
  receiver returns re-enters the pipeline.
- No retry. A failed batch is exit code 4 and names how many batches were
  delivered before it; the next run re-sends everything, and the searches
  de-duplicate.
- Batches stay under 512 KiB and 500 events. The size is an assumption, chosen
  without reading a receiver's limit. Requests time out after 30 seconds.

On a refused batch the error names the status and the first thing to check,
following the table the collector documents
([troubleshooting HEC](https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/10.2/get-data-with-http-event-collector/troubleshoot-http-event-collector)).
The body that would narrow a code down is not read, so a code with several
meanings gets all of them: 400 for an index the token may not write to, a
malformed event, or an invalid or disabled token; 401 for a missing token or an
Authorization header not accepted; 403 for an invalid or disabled token; 429
for a full queue; 500 for an internal error; 503 for a collector that is busy,
unhealthy or shutting down. 413 is not in that table, and carries HTTP's own
meaning, a request larger than the receiver accepts.

## Preflight

`pqc-splunk --check` sends a GET to `/services/collector/health`, the health
endpoint Splunk Enterprise has served since 6.6.0
([HEC endpoints](https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/10.4/get-data-with-http-event-collector/http-event-collector-rest-api-endpoints)),
without the token. The answer separates the four ways a new sender fails before
its first event: no route or a firewall in the way, a certificate this host does
not trust, a collector that answers but is unhealthy, and a health request the
collector refuses. A new sender meets the default-deny firewall before it meets
the token, so the check that needs no credential runs first.

That page does not say whether the health endpoint needs a token. If it does,
the answer reads "health refused with HTTP 401" and exits 4. An answer of any
kind would still show that the route and the certificate work, which the first
live run is to confirm (T29).

## Searches and the dashboard

- `detection/spl/ananke_sector_readiness.spl`: per sector, the latest
  assessment's decision split, with the unknown count as its own column.
- `detection/spl/ananke_intervention_trend.spl`: whether the out-of-cycle work
  shrinks between assessments.
- `detection/splunk/ananke_assessment_dashboard.xml`: a Classic (Simple XML)
  dashboard over the same events. Five searches on open, four panels as
  post-processes of one base search, none refreshing. The index is an input
  defaulting to `pqc`, and the window defaults to 90 days, because an export is
  a snapshot written once per assessment. Tests hold it to the budget and to
  the tri-state rule: every count of vulnerable keys carries its unknown.

## What the export does not do

- It does not export a per-host record, for a first-party estate either. The
  boundary is `data/aggregates/`, the same one the repository draws for
  committed output.
- It does not authenticate the receiver beyond its certificate. A wrong URL
  sends correctly encrypted counts and the token to the wrong collector.
- It does not protect the token at rest. The file's mode is checked; the
  machine it sits on is the operator's.
- It does not check that the receiver understood the batch. A 200 is the whole
  acknowledgement, and the receiving side's health belongs to the receiving
  side's monitoring.
