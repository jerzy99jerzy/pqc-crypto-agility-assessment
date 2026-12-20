# Detection layer

PQC migration usually arrives at a SOC as a compliance sentence: migrate to
post-quantum cryptography by 2030. These rules turn that sentence into three
things a detection engineer can act on: a counted inventory, a capability gate
and a trend line. None of them is an alert. Inventory rules belong in a summary
table refreshed daily or weekly, and routing one to an analyst queue is a
deployment error.

The useful output is two numbers over time: sessions or assets that are
PQC-capable, and sessions or assets that are not. The rest of this folder
exists to produce those two numbers.

## What each rule answers

| Rule | Question |
|---|---|
| `zeek_tls_classical_only_key_exchange.yml` | How many external TLS sessions still use classical-only key agreement? (denominator) |
| `zeek_tls_pqc_hybrid_negotiated.yml` | How many already use a hybrid group? (numerator) |
| `zeek_x509_vulnerable_key_beyond_2030.yml` | Which observed certificates are already past the regulatory milestone? |
| `win_schannel_tls_negotiation_inventory.yml` | What does crypto posture look like on hosts the network sensor never sees? |
| `mde_certificate_inventory_beyond_2030.kql` | Same question for the endpoint certificate store, including internal PKI. |
| `mde_crypto_library_pqc_capability.kql` | On how many hosts can the crypto stack do PQC at all? |
| `sentinel_appgw_tls_migration_burndown.kql` | Trend at the public entry point. |
| `arg_keyvault_key_inventory.kql` | Which stored asymmetric keys outlive the milestone, and which have no rotation plan at all? |
| `spl/tls_key_exchange_inventory.spl` | Numerator and denominator from one filter, so the ratio means something. |
| `spl/x509_vulnerable_key_beyond_milestone.spl` | Which observed certificates have no renewal scheduled before the milestone? |
| `spl/crypto_library_pqc_capability.spl` | Can the fleet's crypto stack negotiate a hybrid group at all? |
| `spl/tls_migration_burndown.spl` | Is the hybrid share moving, and fast enough? |
| `spl/ananke_sector_readiness.spl` | Per sector, what does the latest assessment place on each side of the decision split, and what could it not classify? |
| `spl/ananke_intervention_trend.spl` | Does the out-of-cycle work shrink between assessments? |
| `splunk/ananke_assessment_dashboard.xml` | The two questions above plus keys, capability and the last export, on one page |

The last three read the events `pqc-splunk` writes
([`docs/SPLUNK.md`](../docs/SPLUNK.md)). They work before any sensor is
deployed, and they put the assessment next to the telemetry searches above
them.

## Validation status

| Artefact | How far it has been checked |
|---|---|
| Sigma rule structure | 4 of 4 rules parse with pySigma `SigmaCollection.load_ruleset` (`make lint-sigma`). The full `sigma check` validator set has not run, because its tag validator downloads MITRE D3FEND data. The parse caught one defect: the `\|gte` modifier is numeric-only, so the Zeek x509 expiry comparison uses an epoch value where it had an ISO date. |
| Zeek `ssl.log` / `x509.log` field names | Taken from Zeek documentation. No live sensor has produced them here. |
| Zeek codepoint spelling for 0x11EC | Depends on the Zeek build, so the rules match both the named form and `unknown-4588`. |
| Schannel 36880 field names | Taken from Microsoft documentation. The event is disabled by default. |
| `DeviceTvmCertificateInfo` / `DeviceTvmSoftwareInventory` columns | Taken from Microsoft documentation. Not run against a tenant. |
| Application Gateway log field suffixes | They differ between the two diagnostics collection modes. Not run against a workspace in either mode. |
| Azure Resource Graph key properties | Taken from the ARM representation of `Microsoft.KeyVault/vaults/keys`. Not run against a subscription. |
| SPL structural discipline | 6 of 6 searches pass `make lint-spl`: each states its question, its source and whether it has run against a live indexer; the milestone is a macro; and no search filters on `="true"` in a way that would drop the `unknown` state. |
| Splunk field names (`zeek:ssl`, `zeek:x509`, package inventory) | Taken from Zeek and Splunk documentation. Not run against an indexer. |
| Export event shape (`ananke:*`, `ananke-splunk/1`) | `tests/test_sprint16.py` pins it field by field per sourcetype and delivers it to a loopback TLS server. |
| Dashboard shape | 5 searches dispatched on open and 4 post-processes, none refreshing, counted from the XML. `tests/test_sprint16.py` holds it to at most 6 dispatched searches, none refreshing, every count of vulnerable keys shown with its unknown count, and reads of `ananke:*` sourcetypes of the contract's schema only. |
| Export searches and dashboard in a live Splunk | Field extraction, rendering and search cost stay unobserved until the export runs against a real indexer (T29). |
| Search cost at real telemetry volume | Unknown. It decides whether a search can be scheduled at all, and only a live instance can answer it. |

Every row that says "not run" needs one `getschema` or one sample event before
the query goes into a schedule. That takes minutes in a real tenant, and this
repository cannot do it on your behalf.

## Why SPL as well as KQL

In our judgement Sentinel and Splunk are the two SIEMs most likely to hold a
detection budget among the regulated entities this targets, so content that
runs in only one of them reaches part of that market. Each search is written
for its own SIEM. Splunk gets `tstats` against an accelerated data model where
that is the affordable shape, Sentinel gets the KQL idiom, and each carries its
own source assumption.

Two things are shared. The milestone is a macro on the Splunk side and a
parameter in the pipeline, so the date lives in one place per system. The
version thresholds behind the capability search come from the same primary
sources as `ananke/inventory/pqc_capability.py`, and the search reads them from
a lookup, so the SOC's number and the assessment's number cannot drift apart
unnoticed.

The capability search compares versions on a zero-padded numeric key. As
strings, `"3.5"` sorts below `"3.10"`, and a truncated version would be
classified as not capable. That defect shipped once in the pipeline (F2,
sprint 6).

## What is still missing

No field name outside the export rows has met live data yet. A Splunk dev
instance and an Azure Sentinel dev tenant are both obtainable (T15). The plan
is to stand both up once and validate everything in one session, because
validating piecemeal means writing each query twice.

Sigma rules parse, but nothing yet shows that `sigma convert` turns them into a
deployable query for a named backend (T16), and the converted query is what a
SOC pastes.
