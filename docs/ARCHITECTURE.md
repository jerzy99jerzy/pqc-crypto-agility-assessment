# Architecture

Project codename: ANANKE.

Version 1.7, 2026-12-27: cadence is read from coverage, and the CT source asks
for the www name when the name itself has no current certificate (0.20.0).
Version 1.6 (2026-12-23): selection can come from a seed of named entities,
each sector citing its frame (0.19.0). Version 1.5 (2026-12-22): the aggregate counts names by renewal cadence from the
issuance history, with a minimum of its own, and `runlog.py` counts crt.sh
failures from the run logs (0.18.0). Version 1.4 (2026-12-20): the CT source
keeps issuance history and a collection
status per host, the store retries hosts not collected, and the aggregate counts
three host outcomes (0.17.0). Version 1.3 (2026-12-20): the diagram names what
each source records in place of provenance labels, and the guard node lists fingerprints, which it has
rejected since 0.15.6. Version 1.2 (2026-11-29) added the Splunk export, the
first component that sends assessment output to a network peer, at an address
the operator configures. Version 1.1 (2026-11-15) added the cross-check, the key
inventory, the HTML renderer and the configured milestone, and drew the scorer
reading the raw store, which is what it does.

`docs/METHODOLOGY.md` says what may be claimed from the data, and
`docs/MECHANISMS.md` how each mechanism works. This document shows what talks
to what and where each part is written down. The runtime sequence is in
`README.md`.

Until v0.9.0 the pipeline was a line. The source seam added then branches it at
the first stage, and the branch decides the regime everything downstream runs
under, which a sequence diagram does not show.

## Components

```mermaid
flowchart TD
    subgraph IN["Input: whatever produces certificate bytes"]
        RANK["Tranco ranking or seed of named entities<br/>select_targets.py"] -->|"pinned, hashed"| TGT["targets.yaml<br/>sector -> domains"]
        TGT --> CTS["CrtShSource<br/>modality A, read from CT<br/>issuance history, status per host"]
        CTS <-->|"only network peer"| CT[("crt.sh<br/>public CT log")]
        FIX["fixture.py<br/>clean / partial / hostile"] --> DIR["directory of PEM/DER"]
        OWN["operator's own dump"] --> DIR
        DIR --> PEM["LocalPemSource<br/>modality D, completeness reported"]
    end

    CTS --> PARSE
    PEM --> PARSE["certparse.parse_certificate<br/>never raises, vuln flags tri-state"]
    PARSE --> STORE[("HostStore<br/>data/raw, git-ignored<br/>atomic write, TTL, resumable<br/>hosts not collected retried")]

    CFG["config.py<br/>milestone from weights.yaml"] -.-> AGG
    CFG -.-> SCORE

    STORE --> REG["_regime: one modality per store<br/>mixed store refuses to aggregate"]
    REG --> AGG["aggregate: sector counts, decision layer<br/>with, without, not collected<br/>cadence classes per sector<br/>suppression relaxed only for first party"]
    STORE --> SCORE["hndl_score.py<br/>certificate dimensions x<br/>configured sector horizon"]
    STORE --> XC["crosscheck.py<br/>reported estate vs CT, counts"]

    KMS["key management export"] --> KEYS["keys.py<br/>modality E, operator's export"]
    INV["software inventory export"] --> CAP["pqc_capability.py<br/>capable / not_capable / unknown"]

    AGG --> GUARD{"disclosure guard<br/>forbidden keys, hostnames<br/>IP literals, fingerprints<br/>bucket size"}
    SCORE --> GUARD
    XC --> GUARD
    KEYS --> GUARD
    CAP --> GUARD
    GUARD -->|"violation"| STOP["FAIL CLOSED<br/>nothing written"]
    GUARD -->|"clean"| OUT[("data/aggregates/<br/>counts only, committed")]

    ACT["handshake_demo.py<br/>allowlist: self / reference only"] -->|"names allowlisted hosts"| HSJ[("handshake_demo.json<br/>not walked by the structural guard")]

    OUT --> REP["build_report.py<br/>markdown"]
    HSJ --> REP
    OUT --> HTML["html_report.py<br/>one file, no network"]
    STORE -.->|"date pairs,<br/>first party only"| HTML
    REP --> GUARD2{"guard again, on rendered output"}
    HTML --> GUARD2
    GUARD2 --> DOC["docs/report.md<br/>docs/report.html"]

    OUT --> SPLX["splunk_export.py<br/>pqc-splunk, ananke-splunk/1"]
    SPLX --> GUARD3{"guard again, on every event"}
    GUARD3 -->|"--out, for review"| BATCH[("exports/<br/>batch file, git-ignored")]
    BATCH -->|"--send-file, guarded again"| HEC[("operator-named Splunk HEC<br/>https, verified, no redirect")]
    GUARD3 -->|"--send"| HEC

    STORE -.->|"never"| OUT
    HSJ -.->|"never"| SPLX
```

## Where each block is documented

| Block | What it is | Read |
| --- | --- | --- |
| `select_targets.py` | Ranking or seed list to target list, pinned and hashed so a run is reproducible; emits a manifest with counts, hashes and frame names, never domains | `MECHANISMS.md` §1, `METHODOLOGY.md` §2.1 |
| `CrtShSource` | Third-party estate through public Certificate Transparency. Rate-limited, retried, and the only component that speaks to a third-party service. One query per host keeps the issuance history and the current certificates, and a second asks for `www.<name>` when the name has no current certificate; a host it fails to read is marked not collected | `MECHANISMS.md` §2, §3 |
| `LocalPemSource` | The operator's own certificates, offline, no network peer. Host identity from the signed subject, never the filename | `MECHANISMS.md` §2 |
| `fixture.py` | Three synthetic estates including two adversarial ones, so the offline path runs before a client exists | `THREAT-MODEL.md`, A3 |
| `certparse.parse_certificate` | PEM or DER to a flat record. Never raises; an unrecognised algorithm resolves to `None`, never `False` | `MECHANISMS.md` §3 |
| `HostStore` | One file per host, atomic write, TTL freshness, resumable at host granularity; a host not collected is never fresh. Git-ignored and never committed | `MECHANISMS.md` §4 |
| `runlog.py` | A run's logs and the store to counts of retries and failures by class, rate limiting, 5xx, timeouts, broken connections, bad answers; prints no host name | `FIELD-RUN.md` §2 |
| `_regime` | Resolves one store to one modality, provenance and first-party flag. A store holding two modalities refuses to aggregate | `MECHANISMS.md` §2 |
| `config.py` | Reads the milestone from `weights.yaml` in one place, so every consumer computes against the same date | `MECHANISMS.md` §5, §7 |
| `aggregate` | Host records to sector counts and the decision layer, every observed host counted once as with a certificate, without one, or not collected. Minimum bucket size counted on hosts with a certificate, read from the selection manifest, relaxed only when a source asserted a first-party estate | `MECHANISMS.md` §5 |
| `cadence.py` | Each name's issuance history to one cadence class, read from coverage: renewals, the headroom each left and the gaps between them, with certificates that end inside coverage counted as parallel; per sector, published under a minimum counted on the names with a history | `ROTATION-CADENCE.md`, Definition as implemented |
| disclosure guard | The scope statement as executable code, on structured output and on committed prose. Fails closed | `MECHANISMS.md` §6; `THREAT-MODEL.md`, A1 |
| `hndl_score.py` | Exposure years against the configured milestone, read from the raw store, weights from config, sector horizon named as an assumption | `MECHANISMS.md` §7 |
| `handshake_demo.py` | The one component that sends packets to a named host, restricted to hosts declared `self` or `reference` | `MECHANISMS.md` §8; `THREAT-MODEL.md`, A4 |
| `pqc_capability.py` | Software inventory to PQC capability, with sourced thresholds and a sourced-negative path for confirmed absence | `MECHANISMS.md` §9 |
| `keys.py` | Key management export to counts, wrapping and signing keys on separate clocks | `MECHANISMS.md` §10 |
| `crosscheck.py` | Reported estate against the same operator's public CT footprint; the comparison is asymmetric and writes counts only | `MECHANISMS.md` §11; `THREAT-MODEL.md`, A3 |
| `build_report.py`, `html_report.py` | Rendered deliverables, passed through the guard again before they land on disk | `MECHANISMS.md` §13 |
| `splunk_export.py` | Committed aggregates to Splunk HEC events, one sourcetype per artefact. Every event guarded alone before it is written or sent; verified https only, redirects refused, no retry | `SPLUNK.md`; `MECHANISMS.md` §14; `THREAT-MODEL.md`, B7 and A9 |

The table is kept outside the diagram, so a renamed block leaves a stale row
that review can see. Nothing yet checks that every module is listed (T27 in
`TODO.md`).

## Invariants that cross components

**Named network peers only.** In modality A the only host contacted is crt.sh.
In modality D there is none. Modality B contacts hosts the allowlist declares
and nothing else. The Splunk export contacts the one collector the operator
configures, and it is the only peer named by configuration rather than by
code, so its transport refuses what it can refuse: plain http beyond loopback,
an unverified certificate, a redirect, a token in the URL (`THREAT-MODEL.md`,
B7). Anything that adds a peer is an architectural change and belongs in
`THREAT-MODEL.md` before it belongs in code.

**The store never reaches committed output.** Host-level records exist only
under `data/raw/`, which is git-ignored. The path from store to
`data/aggregates/` runs through counting and then through the guard. The one
sanctioned read outside collection is the HTML horizon chart, which takes
validity date pairs from the store and embeds them for a first-party estate
only (`THREAT-MODEL.md`, B6 and A7). The Splunk export reads
`data/aggregates/` and nothing else, so it inherits this boundary.

**The source decides the regime.** Provenance, modality and first-party status
are properties of where the data came from. No command-line argument can assert
them, which stops anyone switching suppression off for third-party data. The
threshold value is recorded once, by selection, and the stages after it read it
from the manifest; running at another value needs a reason written into the
output.

**Unknown stays unknown.** Parsing, capability resolution and scoring are
tri-state. An unidentified algorithm, an unresolvable version and an absent
sector horizon all resolve to `None` and are reported as unknown. Counted as
negative, they would inflate the share that looks ready, and nothing downstream
could tell the difference.
