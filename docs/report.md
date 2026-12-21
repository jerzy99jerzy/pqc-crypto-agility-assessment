# PQC Crypto-Agility Assessment: Report

Generated 2026-12-21 from committed aggregates. Host-level data was not read for this report.

Counts in this report are read from certificates, handshakes, logs or exports. Where a figure is derived, assumed, or supplied by the party the report is for, the sentence that carries it says so, and the underlying record keeps the same distinction in its `provenance` field.

## 1. Selection and denominator

Source ranking `top-1m.csv`, SHA-256 `039d87d66a7ec215...`: 1000 rows in scope after filters `{'suffix': '.pl', 'top_rank': 138507}`.

Sectors come from keyword rules matched against each domain name, in ruleset `classification.yaml` (SHA-256 `a230c20c96b331cd...`). The organisation behind a domain is not looked up, so a sector is a reading of the name. Unclassified: 861 rows.

| Sector | Selected |
|---|---:|
| government | 47 |
| education | 29 |
| media | 26 |
| retail | 12 |
| telecom | 9 |
| finance | 8 |
| energy | 5 |
| healthcare (below minimum bucket, suppressed downstream) | 2 |
| legal (below minimum bucket, suppressed downstream) | 1 |

This manifest predates 0.18.0 and records no count range across rule orders (T21).

**Classification ambiguity.** 4 domain(s) matched rules from more than one sector and were resolved by config order. Colliding rule sets, with counts:

- `energy.contains:oze | media.contains:radio` : 1
- `finance.contains:fundusz | government.suffix:.gov.pl` : 1
- `government.contains:samorzad | media.contains:portal` : 1
- `government.suffix:.gov.pl | media.contains:portal` : 1

**Known sampling bias** (inferred, not observed): Resolver-traffic rankings overrepresent consumer-facing web properties and underrepresent APIs, B2B services and machine-to-machine endpoints. Long confidentiality horizons concentrate in the underrepresented population, so this sampling systematically undercounts the highest-HNDL assets. Stated here so the limitation travels with the numbers.

## 2. Certificate dimensions

Modality: A_passive_public_ct. Generated 2026-11-28T23:40:29.994634+00:00. Every figure in this section is counted from the leaf certificates collected for each host.

No sector cleared the minimum bucket, so nothing is published at sector level.

Disclosure policy: sector granularity, minimum bucket 5 counted on hosts with a certificate, from the value the selection manifest recorded. Suppressed: education.

_Certificate dimensions describe the served leaf certificate only. They say nothing about the negotiated TLS key exchange, and therefore nothing about PQC readiness of the key agreement. See README section 'What this assessment will not tell you'._

### Issuance cadence

The aggregate predates 0.18.0 and holds no cadence counts. The next collection run records them.

## 3. HNDL exposure

No scoring output present.

## 4. Active PQC demonstration

No handshake output present. Requires OpenSSL 3.5 or later and hosts declared in `config/reference_hosts.yaml`.

## 5. Endpoint crypto capability

No capability analysis present. Run `pqc-capability --inventory` against a software inventory export to answer the question that gates the plan: on how many hosts is the crypto stack capable of a hybrid key exchange at all.

## 6. What this assessment does not tell you

- Bulk data encryption (volumes, databases, object stores under AES) is not in migration scope: AES-256 keeps 128 bits of strength against Grover.
- At rest, the exposure is the layer of RSA and EC keys that wrap data keys. It is counted from an operator-supplied key management export (pqc-keys), not from certificate data.
- Signing keys carry forgery risk on their own horizon, which the HNDL score does not measure.
- Application-layer cryptography, such as keys compiled into binaries or encryption written by hand in application code, is not observable.
- HSM internals beyond the attributes a key management API exposes, and keys held outside any managed service, are not observable.
- Internal PKI is visible only indirectly, through endpoint certificate inventory in the detection layer.
- Code, embedded libraries and certificates pinned inside applications are not observable.
- The key exchange group a third-party service negotiates is not observable from certificate data. It needs an active handshake, which is not performed against third-party estate.
- A certificate that uses RSA says nothing about whether the same service already negotiates a hybrid group.

## 7. Scope

Third-party estate: public Certificate Transparency data only, no active traffic. Active handshakes: operator-owned infrastructure and declared public reference implementations only, enforced by allowlist in code. Aggregation by sector with a minimum bucket size. No organisation is named next to a vulnerability finding.
